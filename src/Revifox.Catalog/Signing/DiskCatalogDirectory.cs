namespace Revifox.Catalog;

/// <summary>
/// <see cref="ICatalogDirectory"/> on a real directory (in production: under the admin-only data directory, created and ACL'd by the
/// engine, never here). Every slot and file name must be a single plain name, so nothing a caller passes can leave the root.
/// Writes are flushed to disk; a slot swap is a directory rename (atomic on one volume).
/// </summary>
public sealed class DiskCatalogDirectory : ICatalogDirectory
{
    private readonly string _root;

    public DiskCatalogDirectory(string root)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        _root = Path.GetFullPath(root);
        Directory.CreateDirectory(_root);
    }

    private static string Plain(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 100 || name is "." or ".." || name[^1] is '.' or ' '
            || name.AsSpan().IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name.AsSpan().IndexOfAny("/\\:") >= 0)
            throw new ArgumentException("Not a single plain name: " + name, nameof(name));
        return name;
    }

    private string SlotPath(string slot) => Path.Combine(_root, Plain(slot));

    public bool SlotExists(string slot) => Directory.Exists(SlotPath(slot));

    public IReadOnlyList<string> ListNames(string slot) =>
        Directory.Exists(SlotPath(slot)) ? [.. Directory.EnumerateFiles(SlotPath(slot)).Select(p => Path.GetFileName(p))] : [];

    public byte[]? Read(string slot, string name)
    {
        var path = Path.Combine(SlotPath(slot), Plain(name));
        if (!File.Exists(path)) return null;
        if (new FileInfo(path).Length > CatalogVerifier.MaxBundleBytes) throw new IOException("Stored file is larger than any valid catalog file.");
        return File.ReadAllBytes(path);
    }

    public void Write(string slot, string name, byte[] data)
    {
        var dir = SlotPath(slot);
        Directory.CreateDirectory(dir);
        using var fs = new FileStream(Path.Combine(dir, Plain(name)), FileMode.Create, FileAccess.Write, FileShare.None);
        fs.Write(data);
        fs.Flush(flushToDisk: true);
    }

    public void DeleteSlot(string slot)
    {
        var dir = SlotPath(slot);
        if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
    }

    public void RenameSlot(string from, string to) => Directory.Move(SlotPath(from), SlotPath(to));
}
