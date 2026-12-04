namespace Revifox.Catalog.Tests;

public sealed class DiskDirectoryTests : IDisposable
{
    private readonly string _tmp = Path.Combine(Path.GetTempPath(), "pch-disk-" + Guid.NewGuid().ToString("N"));
    private readonly DiskCatalogDirectory _d;

    public DiskDirectoryTests() => _d = new DiskCatalogDirectory(Path.Combine(_tmp, "root"));

    public void Dispose() => Directory.Delete(_tmp, recursive: true);

    [Fact]
    public void Files_round_trip_and_slots_rename_atomically()
    {
        _d.Write("staging", "a.bin", [1, 2, 3]);
        Assert.True(_d.SlotExists("staging"));
        Assert.Equal(["a.bin"], _d.ListNames("staging"));
        _d.RenameSlot("staging", "current");
        Assert.False(_d.SlotExists("staging"));
        Assert.Equal(new byte[] { 1, 2, 3 }, _d.Read("current", "a.bin"));
        Assert.Null(_d.Read("current", "missing"));
        Assert.Null(_d.Read("nope", "a.bin"));
        Assert.Empty(_d.ListNames("nope"));
    }

    [Fact]
    public void Renaming_onto_an_existing_slot_or_from_a_missing_one_throws_io()
    {
        _d.Write("a", "x", [1]);
        _d.Write("b", "x", [2]);
        Assert.ThrowsAny<IOException>(() => _d.RenameSlot("a", "b"));
        Assert.ThrowsAny<IOException>(() => _d.RenameSlot("zzz", "c"));
        Assert.Equal(new byte[] { 2 }, _d.Read("b", "x"));
    }

    [Fact]
    public void Delete_is_recursive_and_a_no_op_when_missing()
    {
        _d.Write("a", "x", [1]);
        _d.DeleteSlot("a");
        _d.DeleteSlot("a");
        Assert.False(_d.SlotExists("a"));
    }

    [Theory]
    [InlineData("..")]
    [InlineData(".")]
    [InlineData("")]
    [InlineData("a/b")]
    [InlineData("a\b")]
    [InlineData("..\evil")]
    [InlineData("C:evil")]
    [InlineData("a:stream")]
    [InlineData("trailing.")]
    [InlineData("trailing ")]
    [InlineData("a\0b")]
    public void Names_that_are_not_single_plain_names_never_reach_the_file_system(string bad)
    {
        Assert.Throws<ArgumentException>(() => _d.Write("current", bad, [1]));
        Assert.Throws<ArgumentException>(() => _d.Write(bad, "x", [1]));
        Assert.Throws<ArgumentException>(() => _d.Read("current", bad));
        Assert.Throws<ArgumentException>(() => _d.SlotExists(bad));
        Assert.Throws<ArgumentException>(() => _d.DeleteSlot(bad));
        Assert.Throws<ArgumentException>(() => _d.RenameSlot("current", bad));
        Assert.False(Directory.Exists(Path.Combine(_tmp, "evil")));
    }

    [Fact]
    public void A_stored_file_larger_than_any_valid_catalog_file_is_not_read()
    {
        _d.Write("current", "big", new byte[CatalogVerifier.MaxBundleBytes + 1]);
        Assert.Throws<IOException>(() => _d.Read("current", "big"));
    }
}
