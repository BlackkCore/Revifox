using System.Reflection;
using System.Windows;

namespace Revifox.App.Tests;

public sealed class WpfHostTests
{
    // The product startup would open the real window and read and write this PC's own settings file.
    [Fact]
    public void The_test_application_never_runs_the_product_startup() =>
        WpfHost.Invoke(() => Assert.Null(typeof(App).GetField("_host", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(Application.Current)));
}
