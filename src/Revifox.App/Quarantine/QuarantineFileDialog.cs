using System.Globalization;
using System.Windows;
using Microsoft.Win32;
using Revifox.App.Resources;

namespace Revifox.App.Quarantine;

internal static class QuarantineFileDialog
{
    public static string? Choose()
    {
        var dialog = new OpenFileDialog
        {
            Title = Strings.Get("ChooseQuarantineFile"),
            DereferenceLinks = false,
            AddToRecent = false,
        };
        return dialog.ShowDialog(Application.Current.MainWindow) == true ? dialog.FileName : null;
    }

    public static bool Confirm(string path)
    {
        var message = string.Format(CultureInfo.CurrentCulture, Strings.Get("ConfirmQuarantineFile"), path);
        var options = CultureInfo.CurrentUICulture.TextInfo.IsRightToLeft
            ? MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign : MessageBoxOptions.None;
        return MessageBox.Show(Application.Current.MainWindow, message, Strings.Get("SectionQuarantine"),
            MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No, options) == MessageBoxResult.Yes;
    }
}
