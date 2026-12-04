using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Azure.Identity;
using HexaEight.NhiHost;

namespace NhiApp.Cloud;

/// <summary>
/// OPTIONAL: keep the NHI's SKey seeds as secrets in YOUR Key Vault instead of the NHI's store. A seed only names one of
/// the NHI's own self keys (the platform gives that key only to this NHI), so it is not a secret on its own; keeping it in
/// the vault just means the store alone holds nothing about it. Used when NHI_SEED_VAULT is set (the vault's URL; the
/// deployment sets it when policySeed = keyvault, and then also grants the app "secrets get, set" on that vault).
/// Plain Key Vault REST calls (secrets API 7.4) with the app's managed identity.
/// </summary>
public sealed class KeyVaultSeedStore : INhiSeedStore
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private readonly Uri _vault;
    private readonly TokenCredential _cred = new DefaultAzureCredential();
    public string Describe => "Key Vault " + _vault.Host + " (secrets nhi-seed-*)";

    private KeyVaultSeedStore(Uri vault) { _vault = vault; }

    /// <summary>The vault named by NHI_SEED_VAULT, or null (then the seeds stay in the NHI's store).</summary>
    public static KeyVaultSeedStore? FromEnvironment()
    {
        string s = (Environment.GetEnvironmentVariable("NHI_SEED_VAULT") ?? "").Trim().TrimEnd('/');
        if (s.Length == 0) return null;
        if (!Uri.TryCreate(s, UriKind.Absolute, out var u) || u.Scheme != "https" ||
            !u.Host.EndsWith(".vault.azure.net", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("NHI_SEED_VAULT must be a Key Vault URL (https://<vault>.vault.azure.net).");
        return new KeyVaultSeedStore(u);
    }

    private static string SecretName(string name)
    {
        if (name.Length is 0 or > 100 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            throw new ArgumentException("seed names are letters, digits and '-'", nameof(name));
        return "nhi-seed-" + name;
    }

    private async Task<HttpRequestMessage> RequestAsync(HttpMethod method, string name, CancellationToken ct)
    {
        var token = await _cred.GetTokenAsync(new TokenRequestContext(["https://vault.azure.net/.default"]), ct).ConfigureAwait(false);
        var req = new HttpRequestMessage(method, new Uri(_vault, "/secrets/" + SecretName(name) + "?api-version=7.4"));
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
        return req;
    }

    public async Task<string?> GetAsync(string name, CancellationToken ct)
    {
        using var req = await RequestAsync(HttpMethod.Get, name, ct).ConfigureAwait(false);
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.NotFound) return null;
        if (!resp.IsSuccessStatusCode) throw new InvalidOperationException($"Key Vault secret read: HTTP {(int)resp.StatusCode}");
        return JsonNode.Parse(await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false))?["value"]?.GetValue<string>();
    }

    public async Task<bool> CreateAsync(string name, string seed, CancellationToken ct)
    {
        if (await GetAsync(name, ct).ConfigureAwait(false) is not null) return false;
        using var req = await RequestAsync(HttpMethod.Put, name, ct).ConfigureAwait(false);
        req.Content = new StringContent(new JsonObject { ["value"] = seed }.ToJsonString(), Encoding.UTF8, "application/json");
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) throw new InvalidOperationException($"Key Vault secret write: HTTP {(int)resp.StatusCode}");
        return true;
    }
}
