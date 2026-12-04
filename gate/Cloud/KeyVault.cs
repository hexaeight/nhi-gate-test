using System.Security.Cryptography;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using HexaEight.NhiHost;

namespace NhiApp.Cloud;

/// <summary>
/// YOUR KEYS, IN YOUR KEY VAULT. Two keys, both generated INSIDE your Key Vault (never exportable), which only this app's
/// network can reach (infra/resources.bicep):
///   NHI_SIGN_KEY  nhi-sign, EC P-256: the NHI signs every key request with it; the platform refuses a request without a
///                 valid, fresh signature, so a copied credential is useless anywhere else.
///   NHI_WRAP_KEY  nhi-wrap, RSA 2048: wraps the NHI's store key, so there is no secret in the app settings.
/// The NHI library (HexaEight.NhiHost.dll) never sees a private key: it asks this code for a public key, a signature
/// over a 32-byte digest, or to wrap / unwrap 32 bytes. Managed identity: keys get + list + create + sign + wrapKey +
/// unwrapKey. The keys are created here on first use if they do not exist (the deployment service cannot reach a
/// vault locked to the app's network).
/// </summary>
public sealed class KeyVaultSigningKey : INhiSigningKey
{
    private readonly Uri _uri;
    private readonly KeyVaultKeyIdentifier _id;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private CryptographyClient? _crypto;
    private string? _spki;

    public string Describe => $"Key Vault {_id.VaultUri.Host} key {_id.Name}";

    private KeyVaultSigningKey(Uri keyUri) { _uri = keyUri; _id = new KeyVaultKeyIdentifier(keyUri); }

    /// <summary>The key named by NHI_SIGN_KEY, or null when the NHI is not keyed.</summary>
    public static KeyVaultSigningKey? FromEnvironment()
    {
        string s = (Environment.GetEnvironmentVariable("NHI_SIGN_KEY") ?? "").Trim();
        return s.Length == 0 ? null : new KeyVaultSigningKey(KeyVaultKeys.KeyUri(s, "NHI_SIGN_KEY"));
    }

    public async Task<string> PublicKeySpkiB64Async(CancellationToken ct)
    {
        if (_spki is not null) return _spki;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_spki is not null) return _spki;
            KeyVaultKey k = await KeyVaultKeys.EnsureAsync(_uri, signing: true, ct).ConfigureAwait(false);
            if (k.KeyType != KeyType.Ec && k.KeyType != KeyType.EcHsm)
                throw new InvalidOperationException("NHI_SIGN_KEY must be an EC key (P-256).");
            if (k.Key.CurveName != KeyCurveName.P256)
                throw new InvalidOperationException("NHI_SIGN_KEY must use the P-256 curve.");
            using ECDsa ec = k.Key.ToECDsa();
            _crypto = new CryptographyClient(k.Id, KeyVaultKeys.Cred);
            _spki = Convert.ToBase64String(ec.ExportSubjectPublicKeyInfo());
            return _spki;
        }
        finally { _gate.Release(); }
    }

    public async Task<byte[]> SignDigestAsync(byte[] sha256Digest, CancellationToken ct)
    {
        await PublicKeySpkiB64Async(ct).ConfigureAwait(false);   // the same key version signs every request
        SignResult r = await _crypto!.SignAsync(SignatureAlgorithm.ES256, sha256Digest, ct).ConfigureAwait(false);
        return r.Signature;
    }
}

/// <summary>Wraps / unwraps the NHI's store key with the RSA key named by NHI_WRAP_KEY.</summary>
public sealed class KeyVaultStoreKeyWrapper : IStoreKeyWrapper
{
    private const string Alg = "RSA-OAEP-256";
    private readonly Uri _uri;
    private readonly KeyVaultKeyIdentifier _id;

    public string Describe => $"Key Vault {_id.VaultUri.Host} key {_id.Name}";

    private KeyVaultStoreKeyWrapper(Uri keyUri) { _uri = keyUri; _id = new KeyVaultKeyIdentifier(keyUri); }

    /// <summary>The wrapping key named by NHI_WRAP_KEY, or null (then NHI_STORE_KEY must be set instead).</summary>
    public static KeyVaultStoreKeyWrapper? FromEnvironment()
    {
        string s = (Environment.GetEnvironmentVariable("NHI_WRAP_KEY") ?? "").Trim();
        return s.Length == 0 ? null : new KeyVaultStoreKeyWrapper(KeyVaultKeys.KeyUri(s, "NHI_WRAP_KEY"));
    }

    public async Task<(string KeyId, string Algorithm, byte[] Wrapped)> WrapAsync(byte[] dataKey, CancellationToken ct)
    {
        KeyVaultKey wk = await KeyVaultKeys.EnsureAsync(_uri, signing: false, ct).ConfigureAwait(false);
        if (wk.KeyType != KeyType.Rsa && wk.KeyType != KeyType.RsaHsm)
            throw new InvalidOperationException("NHI_WRAP_KEY must be an RSA key.");
        WrapResult w = await new CryptographyClient(wk.Id, KeyVaultKeys.Cred)
            .WrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, dataKey, ct).ConfigureAwait(false);
        return (w.KeyId, Alg, w.EncryptedKey);
    }

    public async Task<byte[]> UnwrapAsync(string keyId, string algorithm, byte[] wrapped, CancellationToken ct)
    {
        if (algorithm.Length > 0 && algorithm != Alg) throw new InvalidOperationException("stored store-key uses an unknown algorithm");
        // Unwrap only with the configured vault and key (a changed record must not send the NHI elsewhere).
        Uri kidUri = KeyVaultKeys.KeyUri(keyId, "store-key kid");
        var got = new KeyVaultKeyIdentifier(kidUri);
        if (!string.Equals(_id.VaultUri.Host, got.VaultUri.Host, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(_id.Name, got.Name, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("stored store-key was wrapped by a different key than NHI_WRAP_KEY");
        UnwrapResult u = await new CryptographyClient(kidUri, KeyVaultKeys.Cred)
            .UnwrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, wrapped, ct).ConfigureAwait(false);
        return u.Key;
    }
}

/// <summary>
/// The keys are created by the app itself on first use, from inside its network, ONLY when they do not exist, and
/// generated inside Key Vault. If two instances start at once and both create one, every instance uses the OLDEST
/// enabled version, so all of them agree. A key URL with an explicit version is used as given.
/// </summary>
internal static class KeyVaultKeys
{
    internal static readonly DefaultAzureCredential Cred = new();

    internal static Uri KeyUri(string s, string setting)
    {
        if (!Uri.TryCreate(s, UriKind.Absolute, out var u) || u.Scheme != "https" ||
            !u.Host.EndsWith(".vault.azure.net", StringComparison.OrdinalIgnoreCase) ||
            !u.AbsolutePath.StartsWith("/keys/", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(setting + " must be a Key Vault key URL (https://<vault>.vault.azure.net/keys/<name>).");
        return u;
    }

    public static async Task<KeyVaultKey> EnsureAsync(Uri keyUri, bool signing, CancellationToken ct)
    {
        var id = new KeyVaultKeyIdentifier(keyUri);
        var kc = new KeyClient(id.VaultUri, Cred);
        if (!string.IsNullOrEmpty(id.Version))
            return (await kc.GetKeyAsync(id.Name, id.Version, ct).ConfigureAwait(false)).Value;

        string? version = await OldestAsync(kc, id.Name, ct).ConfigureAwait(false);
        if (version is null)
        {
            if (signing)
            {
                var o = new CreateEcKeyOptions(id.Name) { CurveName = KeyCurveName.P256 };
                o.KeyOperations.Add(KeyOperation.Sign);
                o.KeyOperations.Add(KeyOperation.Verify);
                await kc.CreateEcKeyAsync(o, ct).ConfigureAwait(false);
            }
            else
            {
                var o = new CreateRsaKeyOptions(id.Name) { KeySize = 2048 };
                o.KeyOperations.Add(KeyOperation.WrapKey);
                o.KeyOperations.Add(KeyOperation.UnwrapKey);
                await kc.CreateRsaKeyAsync(o, ct).ConfigureAwait(false);
            }
            version = await OldestAsync(kc, id.Name, ct).ConfigureAwait(false)
                      ?? throw new InvalidOperationException($"Key Vault key {id.Name} could not be created");
        }
        return (await kc.GetKeyAsync(id.Name, version, ct).ConfigureAwait(false)).Value;
    }

    private static async Task<string?> OldestAsync(KeyClient kc, string name, CancellationToken ct)
    {
        KeyProperties? oldest = null;
        try
        {
            await foreach (KeyProperties p in kc.GetPropertiesOfKeyVersionsAsync(name, ct).ConfigureAwait(false))
            {
                if (p.Enabled == false) continue;
                if (oldest is null || Earlier(p, oldest)) oldest = p;
            }
        }
        catch (RequestFailedException e) when (e.Status == 404) { return null; }
        return oldest?.Version;
    }

    private static bool Earlier(KeyProperties a, KeyProperties b)
    {
        DateTimeOffset ta = a.CreatedOn ?? DateTimeOffset.MaxValue, tb = b.CreatedOn ?? DateTimeOffset.MaxValue;
        return ta != tb ? ta < tb : string.CompareOrdinal(a.Version, b.Version) < 0;
    }
}
