// STEP 3 - THE GATE (2026-12-04). Runs inside GitHub as main's copy (workflow_run), after something lands on `incoming`.
// Two kinds of package can arrive in incoming/packages/*.json:
//   A. "dde"  (new): the PERSON'S BROWSER sealed a github.apply request to this NHI with its own DDE identity. The gate
//      starts the NHI itself (same library, same keys, reached with this run's GitHub token only) and hands it the request;
//      the library opens it and proves who sent it, and GitHubApply.cs decides. Nothing in between could read or change it.
//   B. vault-sealed (earlier test): the NHI's Function sealed it after DDE proved the person; opened here with the vault
//      keys: 1. signature 2. open 3. fresh + this repo 4. pushed by that person 5. used once 6. allowed branch/paths.
// Allowed changes are committed (or opened as a pull request) as the NHI's GitHub App, author = that person, and the
// verdict is posted as a status on the push. Never prints a secret.
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using HexaEight.NhiHost;
using NhiApp.Cloud;

// DIAGNOSTIC (as step2): every outgoing web request's method, host, path and status (never headers or bodies), so a
// refused key request shows WHERE it was refused (Key Vault or the HexaEight agent) and with which code.
// OFF unless GATE_DIAG=on: on a public repo the run's log is public too (it would show the vault and storage names).
if (Gate.Env("GATE_DIAG") == "on") DiagnosticListener.AllListeners.Subscribe(new HttpLog());

string repo = Gate.Repo, headSha = Gate.HeadSha, pusher = Gate.Pusher;
Console.WriteLine($"GATE: repo {repo}, push {headSha[..Math.Min(10, headSha.Length)]}, pushed by {pusher}, allowed branches [{string.Join(",", Gate.Allowed)}]");

async Task Status(string state, string text) =>
    await Gate.Gh(HttpMethod.Post, $"/repos/{repo}/statuses/{headSha}", Gate.GhToken,
        new JsonObject { ["state"] = state, ["context"] = "hexaeight-gate", ["description"] = text.Length > 140 ? text[..140] : text });

// the NHI itself, started only when a DDE package is in this push
NhiService? nhiSvc = null;
async Task<NhiService> Nhi()
{
    if (nhiSvc is not null) return nhiSvc;
    var store = Stores.FromEnvironment();
    var audit = new AuditTrail(store);
    void Audit(string line) => audit.Write(line);
    var setup = await NhiSetup.FromEnvironmentAsync(store, Audit, KeyVaultSigningKey.FromEnvironment(),
                                                    KeyVaultStoreKeyWrapper.FromEnvironment(), KeyVaultSeedStore.FromEnvironment());
    nhiSvc = new NhiService(setup, new List<IHeiaMemory>(), new List<INhiOps> { new GitHubApply() }, Audit, null, null);
    Console.WriteLine($"GATE: the NHI {await nhiSvc.NameAsync(CancellationToken.None)} is running inside this run (operations: github.apply only)");
    return nhiSvc;
}

// the packages in this push
var commit = await Gate.Gh(HttpMethod.Get, $"/repos/{repo}/commits/{headSha}", Gate.GhToken);
var packages = (commit?["files"] as JsonArray ?? new JsonArray())
    .Select(f => f?["filename"]?.GetValue<string>() ?? "")
    .Where(p => p.StartsWith("incoming/packages/", StringComparison.Ordinal) && p.EndsWith(".json", StringComparison.Ordinal))
    .ToList();
Console.WriteLine($"GATE: {packages.Count} sealed package(s) in this push");
if (packages.Count == 0) { await Status("failure", "No sealed package in this push: nothing goes further."); return; }

int applied = 0;
var verdicts = new List<string>();
foreach (string path in packages)
{
    string name = path.Split('/').Last();
    string tag = name[..Math.Min(8, name.Length)];
    string verdict;
    try
    {
        var file = await Gate.Gh(HttpMethod.Get, $"/repos/{repo}/contents/{path}?ref={headSha}", Gate.GhToken);
        var pkg = JsonNode.Parse(Encoding.UTF8.GetString(Convert.FromBase64String((file?["content"]?.GetValue<string>() ?? "").Replace("\n", ""))))
                  ?? throw new InvalidOperationException("not a package");
        string kind = pkg["kind"] is JsonValue kv0 && kv0.TryGetValue<string>(out var kd) ? kd : "";
        if (kind == "dde")
        {
            (bool ok, string text) = await OpenDdeAsync(pkg);
            if (ok) applied++;
            verdict = $"{tag}: {text}";
        }
        else
        {
            verdict = $"{tag}: {await OpenVaultSealedAsync(pkg)}";
            applied++;
        }
    }
    catch (Exception e)
    {
        verdict = $"{tag}: REFUSED - {e.Message}";
    }
    verdicts.Add(verdict);
    Console.WriteLine("GATE: " + verdict);
}

await Status(applied == packages.Count ? "success" : "failure", string.Join("; ", verdicts));
Console.WriteLine($"GATE: done, {applied} of {packages.Count} applied");

// A. the person's own DDE request: the NHI library opens it and proves the sender; GitHubApply decides
async Task<(bool, string)> OpenDdeAsync(JsonNode pkg)
{
    string body = pkg["body"] is JsonValue bv && bv.TryGetValue<string>(out var b0) ? b0 : "";
    if (body.Length == 0 || body.Length > 2_000_000) throw new InvalidOperationException("not a sealed DDE request");
    var env = JsonNode.Parse(body) ?? throw new InvalidOperationException("not a sealed DDE request");
    string msg = env["msg"] is JsonValue mv && mv.TryGetValue<string>(out var m0) ? m0 : "";
    if (msg.Length == 0) throw new InvalidOperationException("not a sealed DDE request");
    var svc = await Nhi();
    // 12-04 (public repos): a package the NHI delivered carries no email; the NHI kept it in its own store (wrapped by its
    // vault key) under the package id. Put it back for the library (the platform still proves it when the key is issued).
    string pkgId = pkg["id"] is JsonValue iv && iv.TryGetValue<string>(out var i0) ? i0 : "";
    if (env["email"] is null && pkgId.Length == 24 && pkgId.All(Uri.IsHexDigit))
    {
        try
        {
            var kept = JsonNode.Parse((await Gate.Store().GetBlobClient($"github/delivered/{pkgId}.json").DownloadContentAsync()).Value.Content.ToString())!;
            var plainEmail = await new CryptographyClient(new Uri(kept["kid"]!.GetValue<string>()), Gate.Cred)
                .UnwrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, Convert.FromBase64String(kept["email"]!.GetValue<string>()));
            env["email"] = Encoding.UTF8.GetString(plainEmail.Key);
            body = env.ToJsonString();
        }
        catch (Azure.RequestFailedException e) when (e.Status == 404) { /* not delivered by the NHI: the library decides */ }
    }
    Gate.CurrentKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(msg)))[..32].ToLowerInvariant();   // used-once key
    Gate.LastVerdict = "";
    using var stream = new MemoryStream(Encoding.UTF8.GetBytes(body));
    var (status, _, text) = await svc.HandleAsync(stream, "-", CancellationToken.None);
    if (Gate.LastVerdict.Length > 0) return (Gate.LastVerdict.StartsWith("OPENED", StringComparison.Ordinal), Gate.LastVerdict);
    // the library refused before our operation ran (could not open it, sender not proven, ...): its words, never a reply body
    string why = text.StartsWith('{') ? "" : (text.Length > 120 ? text[..120] : text);
    return (false, $"REFUSED - the NHI did not open it (HTTP {status}{(why.Length > 0 ? ": " + why : "")})");
}

// B. sealed by the NHI's Function with the vault keys
async Task<string> OpenVaultSealedAsync(JsonNode pkg)
{
    string sealedJson = pkg["sealed"] is JsonValue sv && sv.TryGetValue<string>(out var s0) ? s0 : "";
    string signKid = pkg["sign_kid"] is JsonValue kv && kv.TryGetValue<string>(out var k0) ? k0 : "";
    string sigText = pkg["signature"] is JsonValue gv && gv.TryGetValue<string>(out var g0) ? g0 : "";
    if (sealedJson.Length == 0 || signKid.Length == 0 || sigText.Length == 0) throw new InvalidOperationException("not a sealed package");
    byte[] signature = Convert.FromBase64String(sigText);

    // 1. signature: the NHI's signing key, in OUR vault only
    var kidUri = new Uri(signKid);
    if (!string.Equals(kidUri.Host, Gate.VaultHost, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("signed by a key outside this NHI's vault");
    var kid = new KeyVaultKeyIdentifier(kidUri);
    var key = (await new KeyClient(kid.VaultUri, Gate.Cred).GetKeyAsync(kid.Name, kid.Version)).Value;
    using (var ec = key.Key.ToECDsa())
        if (!ec.VerifyHash(SHA256.HashData(Encoding.UTF8.GetBytes(sealedJson)), signature)) throw new InvalidOperationException("signature does not match");

    // 2. open it with the NHI's wrapping key
    var s = JsonNode.Parse(sealedJson)!;
    var wrapKid = new Uri(s["wrap_kid"]!.GetValue<string>());
    if (!string.Equals(wrapKid.Host, Gate.VaultHost, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("wrapped by a key outside this NHI's vault");
    byte[] dk = (await new CryptographyClient(wrapKid, Gate.Cred).UnwrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, Convert.FromBase64String(s["wrapped_key"]!.GetValue<string>()))).Key;
    byte[] cipher = Convert.FromBase64String(s["ciphertext"]!.GetValue<string>()), plain = new byte[cipher.Length];
    using (var aes = new AesGcm(dk, 16)) aes.Decrypt(Convert.FromBase64String(s["iv"]!.GetValue<string>()), cipher, Convert.FromBase64String(s["tag"]!.GetValue<string>()), plain);
    CryptographicOperations.ZeroMemory(dk);
    var p = JsonNode.Parse(plain)!;

    // 3. fresh, this repo
    if (!string.Equals(p["repo"]?.GetValue<string>(), repo, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("sealed for another repository");
    var issued = DateTimeOffset.Parse(p["issued_at"]!.GetValue<string>());
    if (DateTimeOffset.UtcNow - issued > TimeSpan.FromMinutes(15)) throw new InvalidOperationException("too old (sealed more than 15 minutes ago)");
    // 4. pushed by the person it was sealed for: BEFORE the package is marked used, so a stolen copy pushed by someone
    //    else cannot burn the real owner's package
    string login = p["github_login"]?.GetValue<string>() ?? "";
    if (!string.Equals(login, pusher, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"pushed by {pusher}, but sealed for {login}");
    // 5. used once
    string nonce = p["nonce"]!.GetValue<string>();
    if (nonce.Length != 32) throw new InvalidOperationException("bad nonce");
    await Gate.ClaimOnceAsync(nonce);
    // 6. allowed branch and paths, then apply
    string branch = p["branch"]!.GetValue<string>();
    var files = p["files"] as JsonArray ?? new JsonArray();
    Gate.CheckBranchAndFiles(branch, files);
    string mode = p["mode"] is JsonValue mv && mv.TryGetValue<string>(out var m0) ? m0 : "commit";
    string result = await Gate.ApplyAsync(login, p["github_id"]?.GetValue<long>() ?? 0, branch, mode, p["message"]!.GetValue<string>(), files, nonce[..8], p["nhi"]?.GetValue<string>() ?? "");
    return $"OPENED, for {login}, {result}";
}
sealed class HttpLog : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>
{
    public void OnNext(DiagnosticListener l) { if (l.Name == "HttpHandlerDiagnosticListener") l.Subscribe(this); }
    public void OnNext(KeyValuePair<string, object?> e)
    {
        if (e.Key != "System.Net.Http.HttpRequestOut.Stop" || e.Value is null) return;
        var t = e.Value.GetType();
        var req = t.GetProperty("Request")?.GetValue(e.Value) as HttpRequestMessage;
        var resp = t.GetProperty("Response")?.GetValue(e.Value) as HttpResponseMessage;
        string outcome = resp is not null ? ((int)resp.StatusCode).ToString() : (t.GetProperty("RequestTaskStatus")?.GetValue(e.Value)?.ToString() ?? "?");
        Console.WriteLine($"{DateTime.UtcNow:HH:mm:ss} DIAG http {req?.Method} {req?.RequestUri?.Host}{req?.RequestUri?.AbsolutePath} -> {outcome}");
    }
    public void OnCompleted() { }
    public void OnError(Exception error) { }
}
