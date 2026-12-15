using System.Windows;
using System.Windows.Data;
using System.Windows.Markup;
using Revifox.App.Resources;

namespace Revifox.App.Design;

/// <summary>Source of the one-time bindings <see cref="T"/> creates: indexer lookup in the current UI culture.</summary>
public sealed class LocSource
{
    public static readonly LocSource Instance = new();
    public string this[string key] => Strings.Get(key);
}

/// <summary>
/// XAML string lookup: <c>Text="{d:T Key}"</c>. On a dependency property it is a one-time binding, so a template shared by windows of different
/// languages resolves the string for each window (a plain value would be frozen into the template at first use). The UI culture must be set before the window is created.
/// </summary>
[MarkupExtensionReturnType(typeof(string))]
public sealed class T(string key) : MarkupExtension
{
    public string Key { get; set; } = key;

    public override object ProvideValue(IServiceProvider serviceProvider) =>
        serviceProvider.GetService(typeof(IProvideValueTarget)) is IProvideValueTarget { TargetProperty: DependencyProperty }
            ? new Binding($"[{Key}]") { Source = LocSource.Instance, Mode = BindingMode.OneTime }.ProvideValue(serviceProvider)
            : Strings.Get(Key);
}
