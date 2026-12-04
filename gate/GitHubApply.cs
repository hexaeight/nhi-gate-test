using System.Text.Json.Nodes;
using HexaEight.NhiHost;

/// <summary>
/// 2026-12-04: the gate's own NHI operation. A "dde-request" package carries a request SEALED BY THE PERSON'S BROWSER
/// IDENTITY to this NHI; Program.cs hands it to the NHI library (NhiService.HandleAsync), which opens it and proves the
/// sender exactly as for any live NHI call (CallerEmail / CallerId below are platform-proven). Then this operation:
///   pusher on GitHub == the GitHub account this person connected (the NHI's own record), BEFORE anything is marked used
///   -> fresh (15 min, the time is inside the sealed request) -> used once -> allowed branch/paths -> apply.
/// </summary>
public sealed class GitHubApply : INhiOps
{
    public string Name => "github";

    public string Description =>
        "Applies a change that the person sealed to this NHI and pushed to the incoming branch: checks it is fresh, used " +
        "once, pushed by the GitHub account that person connected, and for an allowed branch; then commits it or opens a " +
        "pull request. It runs only inside the GitHub gate.";

    public IReadOnlyList<NhiOp> Ops =>
    [
        new NhiOp("github.apply", "write", "Apply a sealed change to an allowed branch (mode commit or pr).",
                  new JsonObject { ["branch"] = "string", ["mode"] = "commit|pr", ["message"] = "string", ["files"] = "[{path, content}]", ["issued_at"] = "ISO time" },
                  Idempotent: true),
    ];

    public async Task<JsonObject> CallAsync(NhiCall call, CancellationToken ct)
    {
        try
        {
            if (call.Op != "github.apply") throw new HeiaRefusal("unknown operation");
            string email = call.CallerEmail.Trim().ToLowerInvariant();
            if (email.Length == 0) throw new HeiaRefusal("no person behind this request");

            // 12-04 "no Bob": pushed by the App's own bot = delivered by this NHI (github.deliver, which accepts a package
            // only from the identity that sealed it). No person's GitHub account is in play; the commit names the agent.
            bool byBot = Gate.BotLogin.Length > 0 && string.Equals(Gate.Pusher, Gate.BotLogin, StringComparison.OrdinalIgnoreCase);
            string login = ""; long gid = 0;
            if (!byBot)
            {
                // who this person is on GitHub: the NHI's own record from github.connect
                var u = await Gate.Store().GetBlobClient($"github/users/{Gate.Hash32(email)}.json").DownloadContentAsync(ct);
                var rec = JsonNode.Parse(u.Value.Content.ToString())!;
                login = rec["github_login"]?.GetValue<string>() ?? "";
                gid = rec["github_id"]?.GetValue<long>() ?? 0;
                if (!string.Equals(login, Gate.Pusher, StringComparison.OrdinalIgnoreCase))
                    throw new HeiaRefusal($"pushed by {Gate.Pusher}, but sealed by a person whose GitHub account is {login}");
            }

            string issued = call.Args["issued_at"] is JsonValue iv && iv.TryGetValue<string>(out var i0) ? i0 : "";
            if (!DateTimeOffset.TryParse(issued, out var at) || DateTimeOffset.UtcNow - at > TimeSpan.FromMinutes(15) || at - DateTimeOffset.UtcNow > TimeSpan.FromMinutes(2))
                throw new HeiaRefusal("not fresh (sealed more than 15 minutes ago, or no time)");
            await Gate.ClaimOnceAsync(Gate.CurrentKey);

            string branch = call.Args["branch"] is JsonValue bv && bv.TryGetValue<string>(out var b0) ? b0 : "";
            string mode = call.Args["mode"] is JsonValue mv && mv.TryGetValue<string>(out var m0) ? m0 : "commit";
            string message = call.Args["message"] is JsonValue sv && sv.TryGetValue<string>(out var s0) ? s0.Trim() : "";
            if (message.Length is 0 or > 300) throw new HeiaRefusal("message must be 1 to 300 characters");
            var files = call.Args["files"] as JsonArray ?? new JsonArray();
            Gate.CheckBranchAndFiles(branch, files);

            string result = await Gate.ApplyAsync(login, gid, branch, mode, message, files, Gate.CurrentKey[..8], call.Nhi,
                                                  byBot ? call.CallerId : null);
            Gate.LastVerdict = byBot
                ? $"OPENED by the NHI over DDE, from agent {call.CallerId} (owner not disclosed), delivered by {Gate.Pusher}, {result}"
                : $"OPENED by the NHI over DDE (from {call.CallerId}), for {login}, {result}";
            return new JsonObject { ["status"] = "applied", ["result"] = result, ["for"] = byBot ? call.CallerId : login };
        }
        catch (Exception e)
        {
            Gate.LastVerdict = "REFUSED - " + e.Message;
            throw e is HeiaRefusal ? e : new HeiaRefusal(e.Message);
        }
    }
}
