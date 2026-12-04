using Azure;
using Azure.Identity;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;
using HexaEight.NhiHost;

namespace NhiApp.Cloud;

/// <summary>
/// YOUR STORE, IN YOUR SUBSCRIPTION: where this NHI keeps its sealed secrets (setup key, credential, your settings) and
/// its audit trail. Values arrive here already encrypted by the NHI. The app's managed identity needs "Storage Blob Data
/// Contributor" on this container only (infra/resources.bicep sets that up).
/// NHI_STORE=azureblob:https://&lt;account&gt;.blob.core.windows.net/&lt;container&gt;
/// </summary>
public sealed class AzureBlobStore : ISecretStore
{
    private readonly BlobContainerClient _c;
    private int _ready;
    public string Describe { get; }

    public AzureBlobStore(string containerUrl)
    {
        if (!containerUrl.StartsWith("https://", StringComparison.Ordinal))
            throw new InvalidOperationException("azureblob store needs an https container URL.");
        _c = new BlobContainerClient(new Uri(containerUrl), new DefaultAzureCredential());
        Describe = "Azure Blob " + _c.Name;
    }

    private async Task EnsureAsync(CancellationToken ct)
    {
        if (Volatile.Read(ref _ready) == 1) return;
        await _c.CreateIfNotExistsAsync(PublicAccessType.None, cancellationToken: ct).ConfigureAwait(false);
        Volatile.Write(ref _ready, 1);
    }

    public async Task<byte[]?> ReadAsync(string name, CancellationToken ct = default)
    {
        await EnsureAsync(ct).ConfigureAwait(false);
        try
        {
            var r = await _c.GetBlobClient(name).DownloadContentAsync(ct).ConfigureAwait(false);
            return r.Value.Content.ToArray();
        }
        catch (RequestFailedException e) when (e.Status == 404) { return null; }
    }

    public async Task<bool> CreateAsync(string name, byte[] value, CancellationToken ct = default)
    {
        await EnsureAsync(ct).ConfigureAwait(false);
        try
        {
            await _c.GetBlobClient(name).UploadAsync(new BinaryData(value),
                new BlobUploadOptions { Conditions = new BlobRequestConditions { IfNoneMatch = ETag.All } }, ct).ConfigureAwait(false);
            return true;
        }
        catch (RequestFailedException e) when (e.Status is 409 or 412) { return false; }
    }

    public async Task WriteAsync(string name, byte[] value, CancellationToken ct = default)
    {
        await EnsureAsync(ct).ConfigureAwait(false);
        await _c.GetBlobClient(name).UploadAsync(new BinaryData(value), overwrite: true, ct).ConfigureAwait(false);
    }

    public async Task AppendAsync(string name, byte[] data, CancellationToken ct = default)
    {
        await EnsureAsync(ct).ConfigureAwait(false);
        var blob = _c.GetAppendBlobClient(name);
        await blob.CreateIfNotExistsAsync(cancellationToken: ct).ConfigureAwait(false);
        using var ms = new MemoryStream(data);
        await blob.AppendBlockAsync(ms, cancellationToken: ct).ConfigureAwait(false);
    }
}

/// <summary>Picks the store named by NHI_STORE: azureblob:&lt;container url&gt; (this template) or file:&lt;dir&gt;.</summary>
public static class Stores
{
    public static ISecretStore FromEnvironment()
    {
        string spec = (Environment.GetEnvironmentVariable("NHI_STORE") ?? "").Trim();
        int i = spec.IndexOf(':');
        if (i <= 0) throw new InvalidOperationException("NHI_STORE is not set (azureblob:<container url> | file:<dir>).");
        string kind = spec[..i].ToLowerInvariant(), arg = spec[(i + 1)..];
        return kind switch
        {
            "azureblob" => new AzureBlobStore(arg),
            "file"      => new FileStore(arg),
            _ => throw new InvalidOperationException("NHI_STORE kind must be azureblob or file."),
        };
    }
}
