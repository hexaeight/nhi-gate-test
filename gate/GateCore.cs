// THE GATE's shared parts (2026-12-04): settings, GitHub calls, "used once" claims, path rules, and applying a change
// (straight commit or pull request) as the NHI's GitHub App. Used by both ways a package can arrive:
//   - "vault-sealed": sealed by the NHI's Function after DDE proved the person (Program.cs opens it with the vault keys)
//   - "dde-request" : sealed by the person's own browser identity, opened by the NHI library itself (GitHubApply.cs)
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Keys.Cryptography;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

static class Gate
{
    public static string Env(string n) => (Environment.GetEnvironmentVariable(n) ?? "").Trim();
    public static readonly string Repo = Env("REPO"), HeadSha = Env("HEAD_SHA"), Pusher = Env("PUSHER"), GhToken = Env("GITHUB_TOKEN");
    public static readonly string AppId = Env("GITHUB_APP_ID"), AppKey = Env("GITHUB_APP_KEY"), Installation = Env("GITHUB_INSTALLATION_ID");
    public static readonly string VaultHost = new Uri(Env("NHI_SIGN_KEY")).Host;
    // the App's own bot: when IT pushed to incoming (github.deliver on the NHI), there is no person's GitHub account in play
    public static readonly string BotLogin = Env("APP_BOT_LOGIN"), BotEmail = Env("APP_BOT_EMAIL");
    public static readonly HashSet<string> Allowed = Env("ALLOWED_BRANCHES").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);
    public static readonly DefaultAzureCredential Cred = new();
    public static readonly HttpClient Http = MakeHttp();
    private static HttpClient MakeHttp() { var h = new HttpClient { Timeout = TimeSpan.FromSeconds(30) }; h.DefaultRequestHeaders.UserAgent.ParseAdd("hexaeight-nhi-gate/1.0"); return h; }

    // set by Program.cs for the DDE package being opened; read by GitHubApply
    public static string CurrentKey = "", CurrentFile = "", LastVerdict = "";

    public static BlobContainerClient Store() => new(new Uri(Env("NHI_STORE")["azureblob:".Length..]), Cred);

    public static async Task<JsonNode?> Gh(HttpMethod m, string path, string bearer, JsonNode? body = null)
    {
        using var req = new HttpRequestMessage(m, "https://api.github.com" + path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        req.Headers.Accept.ParseAdd("application/vnd.github+json");
        req.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        if (body is not null) req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var resp = await Http.SendAsync(req);
        string text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode) throw new InvalidOperationException($"GitHub {(int)resp.StatusCode} on {m} {path.Split('?')[0]}");
        return text.Length == 0 ? null : JsonNode.Parse(text);
    }

    public static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // used once: claim a key in the NHI's store (create-only); a second claim = replay
    public static async Task ClaimOnceAsync(string key)
    {
        if (key.Length < 16 || key.Any(c => !Uri.IsHexDigit(c))) throw new InvalidOperationException("bad package key");
        try { await Store().GetBlobClient($"github/applied/{key}").UploadAsync(BinaryData.FromString(HeadSha), new BlobUploadOptions { Conditions = new BlobRequestConditions { IfNoneMatch = ETag.All } }); }
        catch (RequestFailedException e) when (e.Status is 409 or 412) { throw new InvalidOperationException("already used (replay)"); }
    }

    public static void CheckBranchAndFiles(string branch, JsonArray files)
    {
        if (!Allowed.Contains(branch)) throw new InvalidOperationException($"branch {branch} is not allowed");
        if (files.Count is 0 or > 20) throw new InvalidOperationException("1 to 20 files");
        foreach (var f in files)
        {
            string fp = f?["path"]?.GetValue<string>() ?? "";
            if (fp.Length == 0 || fp.Contains("..") || fp.StartsWith('/') || fp.StartsWith(".github/", StringComparison.OrdinalIgnoreCase) || fp.StartsWith("incoming/", StringComparison.Ordinal))
                throw new InvalidOperationException("not an allowed path: " + fp);
        }
    }

    // apply as the NHI's GitHub App (JWT signed by the App key INSIDE the vault): commit or pull request, author = the person
    // agent != null (12-04, "no Bob"): author = the DDE agent, committer = the App's bot, owner "not disclosed" (trailers)
    public static async Task<string> ApplyAsync(string login, long gid, string branch, string mode, string message, JsonArray files, string tag, string nhi,
                                                string? agent = null)
    {
        if (mode is not ("commit" or "pr")) throw new InvalidOperationException("unknown mode " + mode);
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string head64 = B64Url(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"typ\":\"JWT\"}"));
        string body64 = B64Url(Encoding.UTF8.GetBytes(new JsonObject { ["iat"] = now - 60, ["exp"] = now + 540, ["iss"] = AppId }.ToJsonString()));
        var jwtSig = await new CryptographyClient(new Uri(AppKey), Cred).SignAsync(SignatureAlgorithm.RS256, SHA256.HashData(Encoding.UTF8.GetBytes(head64 + "." + body64)));
        string jwt = head64 + "." + body64 + "." + B64Url(jwtSig.Signature);
        var perms = new JsonObject { ["contents"] = "write" };
        if (mode == "pr") { perms["pull_requests"] = "write"; perms["statuses"] = "write"; }
        var inst = await Gh(HttpMethod.Post, $"/app/installations/{Installation}/access_tokens", jwt,
            new JsonObject { ["repositories"] = new JsonArray(Repo.Split('/')[1]), ["permissions"] = perms });
        string appToken = inst!["token"]!.GetValue<string>();
        try
        {
            var refObj = await Gh(HttpMethod.Get, $"/repos/{Repo}/git/ref/heads/{branch}", appToken);
            string baseSha = refObj!["object"]!["sha"]!.GetValue<string>();
            var baseCommit = await Gh(HttpMethod.Get, $"/repos/{Repo}/git/commits/{baseSha}", appToken);
            var tree = new JsonArray();
            foreach (var f in files)
            {
                var blob = await Gh(HttpMethod.Post, $"/repos/{Repo}/git/blobs", appToken, new JsonObject { ["content"] = f!["content"]!.GetValue<string>(), ["encoding"] = "utf-8" });
                tree.Add(new JsonObject { ["path"] = f["path"]!.GetValue<string>(), ["mode"] = "100644", ["type"] = "blob", ["sha"] = blob!["sha"]!.GetValue<string>() });
            }
            var newTree = await Gh(HttpMethod.Post, $"/repos/{Repo}/git/trees", appToken, new JsonObject { ["base_tree"] = baseCommit!["tree"]!["sha"]!.GetValue<string>(), ["tree"] = tree });
            string when = DateTimeOffset.UtcNow.ToString("o");
            var commitBody = agent is null
                ? new JsonObject
                {
                    ["message"] = message + $"\n\nApplied by HexaEight NHI {nhi} from sealed package {tag} (push {HeadSha[..10]}).",
                    ["tree"] = newTree!["sha"]!.GetValue<string>(), ["parents"] = new JsonArray(baseSha),
                    ["author"] = new JsonObject { ["name"] = login, ["email"] = $"{gid}+{login}@users.noreply.github.com", ["date"] = when },
                }
                : new JsonObject
                {
                    // git trailers (last paragraph, "Key: value"): readable by tools; the owner is not disclosed on GitHub
                    ["message"] = message + "\n\n" +
                                  $"HexaEight-Agent: {agent}\nHexaEight-Owner: not disclosed\nHexaEight-NHI: {nhi}\n" +
                                  $"HexaEight-Package: {tag}\nHexaEight-Delivered-By: {BotLogin} (push {HeadSha[..10]})",
                    ["tree"] = newTree!["sha"]!.GetValue<string>(), ["parents"] = new JsonArray(baseSha),
                    // placeholder address (.invalid never resolves and matches no GitHub account): the domain is decided later
                    ["author"] = new JsonObject { ["name"] = agent, ["email"] = $"{agent}@agent.invalid", ["date"] = when },
                    ["committer"] = new JsonObject { ["name"] = BotLogin, ["email"] = BotEmail, ["date"] = when },
                };
            var newCommit = await Gh(HttpMethod.Post, $"/repos/{Repo}/git/commits", appToken, commitBody);
            string newSha = newCommit!["sha"]!.GetValue<string>();
            if (mode == "pr")
            {
                string prBranch = $"nhi/{tag}";
                await Gh(HttpMethod.Post, $"/repos/{Repo}/git/refs", appToken, new JsonObject { ["ref"] = $"refs/heads/{prBranch}", ["sha"] = newSha });
                var pr = await Gh(HttpMethod.Post, $"/repos/{Repo}/pulls", appToken, new JsonObject
                {
                    ["title"] = message, ["head"] = prBranch, ["base"] = branch,
                    ["body"] = agent is null
                        ? $"Sealed change for **{login}**, opened by HexaEight NHI `{nhi}`'s gate (package `{tag}`, push `{HeadSha[..10]}`). The commit's author is {login}."
                        : $"Sealed change from agent **{agent}** (owner not disclosed), delivered by `{BotLogin}` and opened by HexaEight NHI `{nhi}`'s gate " +
                          $"(package `{tag}`, push `{HeadSha[..10]}`). The commit's author is the agent; its committer is the App.",
                });
                // the App's own mark on the change: a branch rule can REQUIRE this status FROM THE APP, so only pull requests
                // the NHI opened can be merged (a status of the same name from anyone else does not count)
                await Gh(HttpMethod.Post, $"/repos/{Repo}/statuses/{newSha}", appToken, new JsonObject
                {
                    ["state"] = "success", ["context"] = "hexaeight-gate", ["description"] = $"Sealed change opened by HexaEight NHI (package {tag})",
                });
                return $"pull request #{pr!["number"]} into {branch}";
            }
            await Gh(HttpMethod.Patch, $"/repos/{Repo}/git/refs/heads/{branch}", appToken, new JsonObject { ["sha"] = newSha, ["force"] = false });
            return $"applied to {branch} as {newSha[..10]}";
        }
        finally
        {
            try { await Gh(HttpMethod.Delete, "/installation/token", appToken); } catch { /* it expires within the hour anyway */ }
        }
    }

    public static string Hash32(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..32].ToLowerInvariant();
}
