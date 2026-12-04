using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace Revifox.App.Shell;

/// <summary>The few value converters the views share, as ready-made instances for <c>{x:Static}</c>.</summary>
public sealed class Conv : IValueConverter
{
    private readonly Func<object?, object> _map;

    private Conv(Func<object?, object> map) => _map = map;

    /// <summary>true -> Visible, false/null -> Collapsed.</summary>
    public static readonly Conv Show = new(v => v is true ? Visibility.Visible : Visibility.Collapsed);
    /// <summary>true -> Collapsed, false/null -> Visible.</summary>
    public static readonly Conv Hide = new(v => v is true ? Visibility.Collapsed : Visibility.Visible);
    /// <summary>not null -> Visible.</summary>
    public static readonly Conv NotNull = new(v => v is null ? Visibility.Collapsed : Visibility.Visible);
    /// <summary>null -> Visible.</summary>
    public static readonly Conv IsNull = new(v => v is null ? Visibility.Visible : Visibility.Collapsed);
    /// <summary>Empty or null string -> Collapsed.</summary>
    public static readonly Conv HasText = new(v => v is string { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed);
    public static readonly Conv Not = new(v => v is not true);

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => _map(value);
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
