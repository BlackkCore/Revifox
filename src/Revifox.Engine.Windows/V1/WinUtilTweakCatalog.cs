namespace Revifox.Engine.Windows.V1;

public enum TweakGroup
{
    Essential,
    AdvancedCaution,
    CustomizePreferences,
    PerformancePlans,
}

public enum TweakControlKind
{
    Checkbox,
    Toggle,
    DnsSelector,
    MpoSelector,
    OosuButton,
    ActionButton,
}

public sealed record WinUtilTweakDefinition(
    string Id,
    string TitleEn,
    string TitleFa,
    string DescriptionEn,
    string DescriptionFa,
    TweakGroup Group,
    TweakControlKind ControlKind,
    ActionReversibility Reversibility,
    IReadOnlyList<RegEntrySpec> Registry,
    IReadOnlyList<ServiceEntrySpec> Services,
    string? SpecialHandlerKey = null,
    bool RestartExplorerOnChange = false,
    bool RestartRecommended = false);

/// <summary>
/// Complete native Revifox catalog of all 69 official WinUtil tweaks (verified against official WinUtil config).
/// Strictly manual Tweaks only — never auto-applied by Scan &amp; Boost.
/// Zero WinUtil source code or assets copied.
/// </summary>
public static class WinUtilTweakCatalog
{
    public static IReadOnlyList<WinUtilTweakDefinition> All { get; } = BuildAll();

    public static WinUtilTweakDefinition? FindById(string id) =>
        All.FirstOrDefault(t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>Minimal preset: small conservative set of safe tweaks (selection only, never auto-applied).</summary>
    public static IReadOnlySet<string> MinimalPresetIds { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "WPFTweaksActivity",
        "WPFTweaksConsumerFeatures",
        "WPFTweaksDeliveryOptimization",
        "WPFTweaksEndTaskOnTaskbar",
        "WPFTweaksTelemetry",
        "WPFTweaksDeleteTempFiles",
    };

    /// <summary>Standard (Recommended) preset: balanced everyday Windows 11 optimizations (selection only).</summary>
    public static IReadOnlySet<string> StandardPresetIds { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "WPFTweaksActivity",
        "WPFTweaksConsumerFeatures",
        "WPFTweaksDeliveryOptimization",
        "WPFTweaksEndTaskOnTaskbar",
        "WPFTweaksDisableExplorerAutoDiscovery",
        "WPFTweaksLocation",
        "WPFTweaksDisableStoreSearch",
        "WPFTweaksPreventDeviceMetadataFromNetwork",
        "WPFTweaksRestorePoint",
        "WPFTweaksServices",
        "WPFTweaksTelemetry",
        "WPFTweaksDeleteTempFiles",
        "WPFTweaksWidget",
        "WPFTweaksDisableBGapps",
    };

    /// <summary>Advanced preset: Standard tweaks plus approved power-user advanced tweaks (selection only).</summary>
    public static IReadOnlySet<string> AdvancedPresetIds { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "WPFTweaksActivity",
        "WPFTweaksConsumerFeatures",
        "WPFTweaksDeliveryOptimization",
        "WPFTweaksEndTaskOnTaskbar",
        "WPFTweaksDisableExplorerAutoDiscovery",
        "WPFTweaksHiber",
        "WPFTweaksLocation",
        "WPFTweaksDisableStoreSearch",
        "WPFTweaksPreventDeviceMetadataFromNetwork",
        "WPFTweaksRestorePoint",
        "WPFTweaksServices",
        "WPFTweaksTelemetry",
        "WPFTweaksDeleteTempFiles",
        "WPFTweaksWidget",
        "WPFTweaksWPBT",
        "WPFTweaksDisableBGapps",
        "WPFTweaksReservedStorage",
        "WPFTweaksRemoveHomeAndGallery",
        "WPFTweaksEdgeDebloat",
        "WPFTweaksRightClickMenu",
        "WPFTweaksSvcHostSplitting",
        "WPFTweaksDisableNotifications",
        "WPFTweaksTeredo",
        "WPFTweaksDisplay",
        "WPFTweaksWindowsAI",
    };

    private static RegEntrySpec Reg(string hive, string path, string name, string kind, string? value, string? orig, bool removeOnApply = false) =>
        new(hive, path, name, kind, value, orig, removeOnApply);

    private static ServiceEntrySpec Svc(string name, int applyStart, int origStart, bool stopOnApply = false, bool startOnUndo = false) =>
        new(name, applyStart, origStart, stopOnApply, startOnUndo);

    private static IReadOnlyList<WinUtilTweakDefinition> BuildAll() =>
    [
        // ==================== ESSENTIAL TWEAKS (18) ====================
        new("WPFTweaksActivity",
            "Activity History - Disable",
            "غیرفعال کردن تاریخچه فعالیت",
            "Stops Windows from publishing or uploading user activities while preserving clipboard history.",
            "انتشار و بارگذاری تاریخچه فعالیت کاربر در ویندوز را متوقف می‌کند و تاریخچه کلیپ‌بورد را حفظ می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", "DWord", "0", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksDisableBitLocker",
            "BitLocker - Disable",
            "غیرفعال کردن بیت‌لاکر (BitLocker)",
            "Disables BitLocker drive encryption on the system drive.",
            "رمزنگاری بیت‌لاکر را روی درایو سیستم غیرفعال می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.PartlyReversible,
            [], [], SpecialHandlerKey: "BitLocker"),

        new("WPFTweaksConsumerFeatures",
            "ConsumerFeatures - Disable",
            "غیرفعال کردن ویژگی‌های تبلیغاتی ویندوز",
            "Stops promoted app installs and reduces app suggestions from Microsoft Store content.",
            "نصب خودکار برنامه‌های تبلیغاتی و پیشنهادهای فروشگاه مایکروسافت را متوقف می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksDeliveryOptimization",
            "Delivery Optimization - Disable",
            "غیرفعال کردن بهینه‌سازی تحویل (Delivery Optimization)",
            "Stops Windows from using your bandwidth to upload updates to other PCs on the internet or local network.",
            "جلوگیری از استفاده ویندوز از پهنای باند شما برای ارسال آپدیت به سیستم‌های دیگر.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", "DODownloadMode", "DWord", "0", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksDiskCleanup",
            "Disk Cleanup - Run",
            "اجرای پاک‌سازی دیسک (Disk Cleanup)",
            "Runs Windows Disk Cleanup on drive C: and cleans superseded Windows component store updates.",
            "ابزار پاک‌سازی دیسک ویندوز و پاک‌سازی فایل‌های قدیمی آپدیت‌ها را اجرا می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.NotReversible,
            [], [], SpecialHandlerKey: "DiskCleanup"),

        new("WPFTweaksEndTaskOnTaskbar",
            "End Task With Right Click - Enable",
            "فعال کردن پایان کار با کلیک راست در نوار وظیفه",
            "Adds an End Task option directly to the taskbar right-click context menu.",
            "گزینه بستن مستقیم برنامه را به منوی کلیک راست نوار وظیفه اضافه می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings", "TaskbarEndTask", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksDisableExplorerAutoDiscovery",
            "File Explorer Automatic Folder Discovery - Disable",
            "غیرفعال کردن تشخیص خودکار نوع پوشه در اکسپلورر",
            "Disables automatic folder template detection in File Explorer for faster browsing.",
            "تشخیص خودکار نوع پوشه‌ها در فایل اکسپلورر را برای سرعت بیشتر مرور غیرفعال می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags\AllFolders\Shell", "FolderType", "String", "NotSpecified", "<RemoveEntry>"),
            ], [], SpecialHandlerKey: "ExplorerAutoDiscovery"),

        new("WPFTweaksHiber",
            "Hibernation - Disable",
            "غیرفعال کردن حالت خواب عمیق (Hibernation)",
            "Disables Hibernation and removes hiberfil.sys to reclaim disk space (best suited for desktops).",
            "حالت خواب عمیق را غیرفعال می‌کند تا فضای دیسک آزاد شود (مناسب سیستم‌های رومیزی).",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HibernateEnabled", "DWord", "0", "1"),
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FlyoutMenuSettings", "ShowHibernateOption", "DWord", "0", "1"),
            ], [], SpecialHandlerKey: "Hibernation"),

        new("WPFTweaksLocation",
            "Location Tracking - Disable",
            "غیرفعال کردن ردیابی موقعیت مکانی",
            "Disables Windows location services, sensor permission, and automatic map updates.",
            "سرویس موقعیت مکانی ویندوز، مجوز حسگر مکان و به‌روزرسانی خودکار نقشه‌ها را غیرفعال می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value", "String", "Deny", "Allow"),
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}", "SensorPermissionState", "DWord", "0", "1"),
                Reg("HKLM", @"SYSTEM\Maps", "AutoUpdateEnabled", "DWord", "0", "1"),
            ], [Svc("lfsvc", 4, 3, stopOnApply: true)]),

        new("WPFTweaksDisableStoreSearch",
            "Microsoft Store Recommended Search Results - Disable",
            "غیرفعال کردن پیشنهادهای جستجوی فروشگاه مایکروسافت",
            "Reduces Microsoft Store search recommendations and promoted search catalog updates.",
            "پیشنهادهای جستجو و کاتالوگ‌های تبلیغاتی فروشگاه مایکروسافت را غیرفعال می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled", "DWord", "0", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled", "DWord", "0", "1"),
            ], []),

        new("WPFTweaksPreventDeviceMetadataFromNetwork",
            "Prevent Device Companion Apps",
            "جلوگیری از نصب خودکار برنامه‌های جانبی سخت‌افزار",
            "Prevents Windows from automatically downloading device metadata and companion apps when connecting hardware.",
            "از دانلود خودکار نرم‌افزارهای جانبی هنگام اتصال سخت‌افزارهای جدید جلوگیری می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\Device Metadata", "PreventDeviceMetadataFromNetwork", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksRestorePoint",
            "Restore Point - Create",
            "ایجاد نقطه بازیابی سیستم",
            "Creates a Windows System Restore Point immediately (bypassing the 24-hour frequency throttle if needed).",
            "بلافاصله یک نقطه بازیابی سیستم در ویندوز ایجاد می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.NotReversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore", "SystemRestorePointCreationFrequency", "DWord", "0", "1440"),
            ], [], SpecialHandlerKey: "CreateRestorePoint"),

        new("WPFTweaksServices",
            "Services - Set to Manual",
            "تنظیم سرویس‌های غیرضروری روی حالت دستی",
            "Switches non-essential background services (Offline Files, DiagTrack, MapsBroker, StorSvc, SharedAccess) to Manual or Disabled.",
            "سرویس‌های پس‌زمینه غیرضروری را روی حالت دستی یا غیرفعال تنظیم می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [],
            [
                Svc("CscService", 4, 3),
                Svc("DiagTrack", 4, 2, stopOnApply: true),
                Svc("MapsBroker", 3, 2),
                Svc("StorSvc", 3, 2),
                Svc("SharedAccess", 4, 3),
            ]),

        new("WPFTweaksRevertStartMenu",
            "Start Menu Previous Layout - Enable",
            "فعال کردن چیدمان قبلی منوی استارت",
            "Restores the previous Windows 11 Start Menu layout feature override where supported.",
            "چیدمان قبلی منوی استارت ویندوز ۱۱ را در نسخه‌های پشتیبانی‌شده بازمی‌گرداند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\ControlSet001\Control\FeatureManagement\Overrides\8\3036241548", "EnabledState", "DWord", "1", "<RemoveEntry>"),
            ], [], RestartRecommended: true),

        new("WPFTweaksTelemetry",
            "Telemetry - Disable",
            "غیرفعال کردن تله‌متری ویندوز",
            "Disables Microsoft diagnostic telemetry policies, tailored experiences, advertising ID, and DiagTrack/WerSvc services.",
            "ارسال داده‌های تشخیصی مایکروسافت، شناسه تبلیغاتی و سرویس‌های تله‌متری را غیرفعال می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Input\TIPC", "Enabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", "DWord", "1", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", "DWord", "1", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\InputPersonalization\TrainedDataStore", "HarvestContacts", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Personalization\Settings", "AcceptedPrivacyPolicy", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Siuf\Rules", "PeriodInNanoSeconds", "QWord", null, "<RemoveEntry>", removeOnApply: true),
            ],
            [
                Svc("DiagTrack", 4, 2, stopOnApply: true),
                Svc("WerSvc", 4, 3, stopOnApply: true),
            ], SpecialHandlerKey: "TelemetryExtra"),

        new("WPFTweaksDeleteTempFiles",
            "Temporary Files - Remove",
            "حذف فایل‌های موقت",
            "Clears safe temporary files from User Temp and Windows Temp folders.",
            "فایل‌های موقت امن را از پوشه‌های Temp کاربر و ویندوز پاک می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.NotReversible,
            [], [], SpecialHandlerKey: "DeleteTempFiles"),

        new("WPFTweaksWidget",
            "Widgets - Remove",
            "حذف ویجت‌های ویندوز",
            "Removes the Windows Widgets package (WebExperience / WidgetsPlatformRuntime) from the taskbar.",
            "بسته ویجت‌های ویندوز را از نوار وظیفه حذف می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.NotReversible,
            [], [], SpecialHandlerKey: "RemoveWidgets", RestartExplorerOnChange: true),

        new("WPFTweaksWPBT",
            "Windows Platform Binary Table (WPBT) - Disable",
            "غیرفعال کردن جدول باینری پلتفرم ویندوز (WPBT)",
            "Prevents OEM firmware from executing pre-boot vendor binaries via ACPI WPBT.",
            "از اجرای برنامه‌های پیش‌فرض سازنده سخت‌افزار در زمان راه‌اندازی از طریق WPBT جلوگیری می‌کند.",
            TweakGroup.Essential, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\Session Manager", "DisableWpbtExecution", "DWord", "1", "<RemoveEntry>"),
            ], [], RestartRecommended: true),

        // ==================== ADVANCED TWEAKS - CAUTION (24) ====================
        new("WPFTweaksBlockAdobeNet",
            "Adobe URL Block List - Enable",
            "فعال کردن فهرست مسدودسازی آدرس‌های Adobe",
            "Adds Adobe telemetry/activation domains to the Windows hosts file and flushes DNS.",
            "دامنه‌های تله‌متری Adobe را به فایل hosts اضافه کرده و کش DNS را پاک می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "AdobeBlock"),

        new("WPFTweaksDisableBGapps",
            "Background Apps - Disable",
            "غیرفعال کردن برنامه‌های پس‌زمینه فروشگاه",
            "Disables Microsoft Store apps from running in the background.",
            "اجرای پس‌زمینه برنامه‌های فروشگاه مایکروسافت را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", "DWord", "1", "0"),
            ], []),

        new("WPFTweaksBraveDebloat",
            "Brave Browser - Debloat",
            "سبک‌سازی مرورگر Brave",
            "Disables Brave Rewards, Leo AI, Crypto Wallet, VPN, News, Talk, Tor, and telemetry via policy.",
            "پاداش‌ها، هوش مصنوعی Leo، کیف پول، VPN و تله‌متری مرورگر Brave را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveRewardsDisabled", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveWalletDisabled", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveVPNDisabled", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveAIChatEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveStatsPingEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveNewsDisabled", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveTalkDisabled", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "TorDisabled", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "BraveP3AEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "UrlKeyedAnonymizedDataCollectionEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "SafeBrowsingExtendedReportingEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\BraveSoftware\Brave", "MetricsReportingEnabled", "DWord", "0", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksUTC",
            "Date & Time - Set Time to UTC",
            "تنظیم ساعت سخت‌افزاری روی UTC",
            "Configures Windows to treat the hardware clock as UTC (helpful for dual-booting Linux).",
            "ساعت سخت‌افزاری ویندوز را روی UTC تنظیم می‌کند (مناسب سیستم‌های دوسیستم‌عامله با لینوکس).",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\TimeZoneInformation", "RealTimeIsUniversal", "QWord", "1", "0"),
            ], []),

        new("WPFTweaksReservedStorage",
            "Disable Reserved Storage",
            "غیرفعال کردن فضای ذخیره رزروشده ویندوز",
            "Disables Windows Reserved Storage (7–10 GB reserved for updates). Re-enable before major feature updates.",
            "فضای ذخیره رزروشده ویندوز را غیرفعال می‌کند تا فضای دیسک آزاد شود.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "ReservedStorage"),

        new("WPFTweaksRemoveHomeAndGallery",
            "File Explorer Home and Gallery - Disable",
            "حذف بخش‌های Home و Gallery از فایل اکسپلورر",
            "Hides Home and Gallery from File Explorer navigation and opens File Explorer to This PC.",
            "بخش‌های Home و Gallery را از نوار کناری فایل اکسپلورر مخفی کرده و This PC را پیش‌فرض می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Classes\CLSID\{f874310e-b6b7-47dc-bc84-b9e6b38f5903}", "System.IsPinnedToNameSpaceTree", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Classes\CLSID\{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}", "System.IsPinnedToNameSpaceTree", "DWord", "0", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "LaunchTo", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksDisableIPv6",
            "IPv6 - Disable",
            "غیرفعال کردن IPv6",
            "Disables IPv6 components and network adapter IPv6 bindings.",
            "پروتکل IPv6 را در تنظیمات شبکه غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "DisabledComponents", "DWord", "255", "0"),
            ], [], SpecialHandlerKey: "DisableIPv6", RestartRecommended: true),

        new("WPFTweaksIPv46",
            "IPv6 - Set IPv4 as Preferred",
            "اولویت دادن به IPv4 نسبت به IPv6",
            "Sets IPv4 as preferred over IPv6 in the prefix policy table.",
            "اولویت اتصال شبکه را روی IPv4 نسبت به IPv6 تنظیم می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "DisabledComponents", "DWord", "32", "0"),
            ], [], RestartRecommended: true),

        new("WPFTweaksLogiBlock",
            "Logitech Download Assistant Auto-Install - Disable",
            "مسدود کردن نصب خودکار Logitech Download Assistant",
            "Blocks Windows Update from reinstalling Logitech Download Assistant automatically.",
            "از نصب خودکار نرم‌افزار Logitech Download Assistant هنگام اتصال دستگاه جلوگیری می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "LogiBlock"),

        new("WPFTweaksEdgeDebloat",
            "Microsoft Edge - Debloat",
            "سبک‌سازی مرورگر Microsoft Edge",
            "Disables Edge telemetry, shopping assistant, collections, widgets, rewards, and promotional prompts via policy.",
            "تله‌متری، دستیار خرید، ویجت‌ها و پیشنهادهای تبلیغاتی مرورگر اج را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\EdgeUpdate", "CreateDesktopShortcutDefault", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist", "1", "String", "ofefcgjbeghpigppfmkologfjadafddi", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "ShowRecommendationsEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "HideFirstRunExperience", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "UserFeedbackAllowed", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "ConfigureDoNotTrack", "DWord", "1", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "AlternateErrorPagesEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "EdgeCollectionsEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "EdgeShoppingAssistantEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "MicrosoftEdgeInsiderPromotionEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "ShowMicrosoftRewards", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "WebWidgetAllowed", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "DiagnosticData", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "EdgeAssetDeliveryServiceEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "WalletDonationEnabled", "DWord", "0", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "DefaultBrowserSettingsCampaignEnabled", "DWord", "0", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksRemoveEdge",
            "Microsoft Edge - Remove",
            "حذف مرورگر Microsoft Edge",
            "Uninstalls Microsoft Edge system-wide using its built-in installer. Undo reinstalls Edge via WinGet.",
            "مرورگر Microsoft Edge را از سیستم حذف می‌کند. بازگردانی آن را دوباره از طریق WinGet نصب می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.PartlyReversible,
            [], [], SpecialHandlerKey: "RemoveEdge"),

        new("WPFTweaksRemoveOneDrive",
            "Microsoft OneDrive - Remove",
            "حذف Microsoft OneDrive",
            "Safely uninstalls OneDrive while preserving your personal files and disables OneSyncSvc.",
            "برنامه OneDrive را بدون حذف فایل‌های شخصی شما حذف می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.PartlyReversible,
            [], [Svc("OneSyncSvc", 4, 2)], SpecialHandlerKey: "RemoveOneDrive"),

        new("WPFTweaksRazerBlock",
            "Razer Software Auto-Install - Disable",
            "مسدود کردن نصب خودکار نرم‌افزار Razer",
            "Prevents automatic Razer installer deployment when plugging in Razer peripherals.",
            "از نصب خودکار نرم‌افزار Razer هنگام اتصال لوازم جانبی جلوگیری می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching", "SearchOrderConfig", "DWord", "0", "1"),
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Device Installer", "DisableCoInstallers", "DWord", "1", "0"),
            ], [], SpecialHandlerKey: "RazerBlock"),

        new("WPFTweaksDisableWarningForUnsignedRdp",
            "RDP Unsigned File Warnings - Disable",
            "غیرفعال کردن هشدار فایل‌های RDP بدون امضا",
            "Disables warning prompts when launching unsigned .rdp files.",
            "هشدار هنگام باز کردن فایل‌های RDP بدون امضا را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client", "RedirectionWarningDialogVersion", "DWord", "1", "<RemoveEntry>"),
                Reg("HKCU", @"SOFTWARE\Microsoft\Terminal Server Client", "RdpLaunchConsentAccepted", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksRightClickMenu",
            "Right-Click Menu Previous Layout - Enable",
            "فعال کردن منوی کلیک راست کلاسیک ویندوز",
            "Restores the full classic right-click context menu in Windows 11 File Explorer.",
            "منوی کلیک راست کلاسیک و کامل را در فایل اکسپلورر ویندوز ۱۱ بازمی‌گرداند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32", "", "String", "", "<RemoveEntry>"),
            ], [], SpecialHandlerKey: "ClassicRightClick", RestartExplorerOnChange: true),

        new("WPFTweaksStorage",
            "Storage Sense - Disable",
            "غیرفعال کردن حسگر حافظه (Storage Sense)",
            "Disables automatic background temporary file cleanup by Windows Storage Sense.",
            "پاک‌سازی خودکار فایل‌ها توسط Storage Sense ویندوز را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "01", "DWord", "0", "1"),
            ], []),

        new("WPFTweaksSvcHostSplitting",
            "svchost.exe Splitting - Disable",
            "غیرفعال کردن جداسازی فرآیندهای svchost.exe",
            "Sets SvcHostSplitThresholdInKB above physical RAM to reduce svchost process count. Restart required.",
            "تعداد فرآیندهای جداگانه svchost را کاهش می‌دهد (نیازمند راه‌اندازی مجدد).",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "SvcHostSplitting", RestartRecommended: true),

        new("WPFTweaksDisableNotifications",
            "System Tray Notifications & Calendar - Disable",
            "غیرفعال کردن اعلان‌ها و تقویم سینی سیستم",
            "Disables Windows Notification Center, toast notifications, and the taskbar calendar flyout.",
            "مرکز اعلان‌ها، پیام‌های بازشو و تقویم نوار وظیفه را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Policies\Microsoft\Windows\Explorer", "DisableNotificationCenter", "DWord", "1", "<RemoveEntry>"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\PushNotifications", "ToastEnabled", "DWord", "0", "1"),
            ], []),

        new("WPFTweaksTeredo",
            "Teredo - Disable",
            "غیرفعال کردن تونل Teredo",
            "Disables Teredo IPv6 tunneling to reduce networking overhead (some Xbox/multiplayer games may use Teredo).",
            "تونل شبکه Teredo را غیرفعال می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "DisabledComponents", "DWord", "1", "0"),
            ], [], SpecialHandlerKey: "Teredo"),

        new("WPFTweaksDisplay",
            "Visual Effects - Set to Best Performance",
            "تنظیم جلوه‌های بصری برای بیشترین کارایی",
            "Configures Windows visual effects and animations for maximum responsiveness.",
            "انیمیشن‌ها و جلوه‌های بصری ویندوز را برای بیشترین سرعت پاسخ‌گویی تنظیم می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Control Panel\Desktop", "DragFullWindows", "String", "0", "1"),
                Reg("HKCU", @"Control Panel\Desktop", "MenuShowDelay", "String", "200", "400"),
                Reg("HKCU", @"Control Panel\Desktop\WindowMetrics", "MinAnimate", "String", "0", "1"),
                Reg("HKCU", @"Control Panel\Keyboard", "KeyboardDelay", "String", "0", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ListviewAlphaSelect", "DWord", "0", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ListviewShadow", "DWord", "0", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAnimations", "DWord", "0", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "VisualFXSetting", "DWord", "3", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\DWM", "EnableAeroPeek", "DWord", "0", "1"),
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarMn", "DWord", "0", "1"),
                Reg("HKCU", @"Control Panel\Desktop", "UserPreferencesMask", "Binary", "9012038010000000", "<RemoveEntry>"),
            ], []),

        new("WPFTweaksWindowsAI",
            "Windows AI - Disable And Remove",
            "حذف و غیرفعال کردن ویژگی‌های هوش مصنوعی ویندوز",
            "Disables Notepad AI, hides AI Components in Settings, removes Copilot/CoreAI packages, and disables Recall.",
            "قابلیت‌های هوش مصنوعی ویندوز، Copilot و Recall را غیرفعال و حذف می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.PartlyReversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "SettingsPageVisibility", "String", "hide:aicomponents", "<RemoveEntry>"),
                Reg("HKLM", @"SOFTWARE\Policies\WindowsNotepad", "DisableAIFeatures", "DWord", "1", "<RemoveEntry>"),
            ], [Svc("WSAIFabricSvc", 4, 3, stopOnApply: true)], SpecialHandlerKey: "WindowsAI"),

        new("WPFTweaksDisableSearchIndexing",
            "Windows Search Indexing - Disable",
            "غیرفعال کردن نمایه‌سازی جستجوی ویندوز",
            "Stops and disables Windows Search (WSearch) to reduce background disk activity. File searches will be slower.",
            "سرویس جستجوی ویندوز (WSearch) را متوقف و غیرفعال می‌کند تا فعالیت دیسک کاهش یابد.",
            TweakGroup.AdvancedCaution, TweakControlKind.Checkbox, ActionReversibility.Reversible,
            [], [Svc("WSearch", 4, 2, stopOnApply: true, startOnUndo: true)]),

        new("WPFOOSUbutton",
            "O&O ShutUp10++ - Run",
            "اجرای O&O ShutUp10++",
            "Downloads the official standalone O&O ShutUp10++ utility, verifies its digital signature, and launches it separately.",
            "نسخه رسمی و مستقل O&O ShutUp10++ را دانلود، امضای دیجیتال آن را بررسی و به صورت جداگانه اجرا می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.OosuButton, ActionReversibility.NotReversible,
            [], [], SpecialHandlerKey: "OOSU10"),

        new("WPFchangedns",
            "DNS - Set to:",
            "تنظیم DNS شبکه",
            "Sets IPv4 DNS servers on active network adapters to a trusted preset (Default/DHCP, Cloudflare, Google, Quad9, OpenDNS, AdGuard).",
            "سرور DNS اتصالات فعال شبکه را روی یک گزینه معتبر تنظیم می‌کند.",
            TweakGroup.AdvancedCaution, TweakControlKind.DnsSelector, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "DnsPreset"),

        // ==================== CUSTOMIZE PREFERENCES (25: 24 TOGGLES + MPO) ====================
        new("WPFToggleDetailedBSoD",
            "BSoD Verbose Mode",
            "نمایش جزئیات کامل صفحه آبی (BSoD)",
            "Displays technical diagnostic parameters during a Windows stop error.",
            "پارامترهای فنی بیشتر را هنگام خطای توقف ویندوز نمایش می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\CrashControl", "DisplayParameters", "DWord", "1", "0"),
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\CrashControl", "DisableEmoticon", "DWord", "1", "0"),
            ], []),

        new("WPFToggleDarkMode",
            "Dark Theme for Windows",
            "تم تاریک ویندوز",
            "Toggles Dark Mode for Windows system UI and supported apps.",
            "حالت تاریک را برای رابط کاربری ویندوز و برنامه‌ها تغییر می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", "DWord", "0", "1"),
                Reg("HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme", "DWord", "0", "1"),
            ], []),

        new("WPFToggleLongPaths",
            "Enable Long Paths",
            "فعال کردن مسیرهای طولانی فایل",
            "Enables Win32 support for file paths longer than 260 characters.",
            "پشتیبانی از مسیرهای فایل طولانی‌تر از ۲۶۰ کاراکتر را فعال می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\FileSystem", "LongPathsEnabled", "DWord", "1", "0"),
            ], []),

        new("WPFToggleShowExt",
            "File Explorer File Extensions",
            "نمایش پسوند فایل‌ها در فایل اکسپلورر",
            "Shows file extensions (.exe, .png, etc.) in File Explorer.",
            "پسوند فایل‌ها را در فایل اکسپلورر نمایش می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", "DWord", "0", "1"),
            ], [], RestartExplorerOnChange: false),

        new("WPFToggleHiddenFiles",
            "File Explorer Hidden Files",
            "نمایش فایل‌های مخفی در فایل اکسپلورر",
            "Reveals hidden files and folders in File Explorer.",
            "فایل‌ها و پوشه‌های مخفی را در فایل اکسپلورر نمایش می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden", "DWord", "1", "2"),
            ], [], RestartExplorerOnChange: false),

        new("WPFToggleGameMode",
            "Game Mode",
            "حالت بازی ویندوز (Game Mode)",
            "Prioritizes system resources for games when playing.",
            "منابع سیستم را هنگام اجرای بازی‌ها در اولویت قرار می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\GameBar", "AllowAutoGameMode", "DWord", "1", "0"),
                Reg("HKCU", @"Software\Microsoft\GameBar", "AutoGameModeEnabled", "DWord", "1", "0"),
            ], []),

        new("WPFToggleDisableLockscreen",
            "Lock Screen - Disable",
            "غیرفعال کردن صفحه قفل (Lock Screen)",
            "Skips the Lock Screen and goes directly to the sign-in prompt on boot and wake.",
            "صفحه قفل را رد می‌کند و مستقیماً به صفحه ورود می‌رود.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\Personalization", "NoLockScreen", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFToggleLoginBlur",
            "Logon Screen Acrylic Blur",
            "تاری پس‌زمینه صفحه ورود",
            "Toggles the acrylic blur effect on the Windows sign-in screen background.",
            "افکت تاری پس‌زمینه را در صفحه ورود ویندوز تغییر می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "DisableAcrylicBackgroundOnLogon", "DWord", "0", "1"),
            ], []),

        new("WPFToggleVerboseLogon",
            "Logon Verbose Mode",
            "نمایش جزئیات هنگام ورود و خروج",
            "Shows detailed status messages during Windows startup and shutdown.",
            "پیام‌های وضعیت دقیق‌تر را هنگام شروع و خاموش شدن ویندوز نمایش می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "VerboseStatus", "DWord", "1", "0"),
            ], []),

        new("WPFToggleNewOutlook",
            "Microsoft Outlook New Version",
            "نسخه جدید Microsoft Outlook",
            "Controls whether Windows uses the new Outlook app experience.",
            "استفاده از نسخه جدید برنامه Outlook را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"SOFTWARE\Microsoft\Office\16.0\Outlook\Preferences", "UseNewOutlook", "DWord", "1", "0"),
                Reg("HKCU", @"Software\Microsoft\Office\16.0\Outlook\Options\General", "HideNewOutlookToggle", "DWord", "0", "1"),
                Reg("HKCU", @"Software\Policies\Microsoft\Office\16.0\Outlook\Options\General", "DoNewOutlookAutoMigration", "DWord", "0", "0"),
                Reg("HKCU", @"Software\Policies\Microsoft\Office\16.0\Outlook\Preferences", "NewOutlookMigrationUserSetting", "DWord", "0", "<RemoveEntry>"),
            ], []),

        new("WPFToggleMouseAcceleration",
            "Mouse Acceleration",
            "شتاب‌دهی ماوس (Enhance Pointer Precision)",
            "Toggles Windows mouse pointer acceleration.",
            "شتاب‌دهی نشانگر ماوس در ویندوز را فعال یا غیرفعال می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Control Panel\Mouse", "MouseSpeed", "String", "1", "0"),
                Reg("HKCU", @"Control Panel\Mouse", "MouseThreshold1", "String", "6", "0"),
                Reg("HKCU", @"Control Panel\Mouse", "MouseThreshold2", "String", "10", "0"),
            ], []),

        new("WPFToggleNumLock",
            "Num Lock on Startup",
            "فعال بودن Num Lock هنگام راه‌اندازی",
            "Turns Num Lock on automatically when Windows starts.",
            "کلید Num Lock را هنگام شروع ویندوز به صورت خودکار روشن می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKU", @".Default\Control Panel\Keyboard", "InitialKeyboardIndicators", "String", "2", "0"),
                Reg("HKCU", @"Control Panel\Keyboard", "InitialKeyboardIndicators", "String", "2", "0"),
            ], []),

        new("WPFToggleStandbyFix",
            "S0 Sleep Network Connectivity",
            "اتصال شبکه در حالت خواب S0",
            "Toggles network connectivity while on Modern Standby (S0 low-power idle).",
            "اتصال شبکه هنگام حالت خواب مدرن S0 را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9", "ACSettingIndex", "DWord", "1", "0"),
            ], []),

        new("WPFToggleS3Sleep",
            "S3 Sleep",
            "حالت خواب کلاسیک S3",
            "Switches between Modern Standby (S0) and traditional S3 Sleep.",
            "بین حالت خواب مدرن و خواب کلاسیک S3 جابه‌جا می‌شود.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\Power", "PlatformAoAcOverride", "DWord", "0", "<RemoveEntry>"),
            ], [], RestartRecommended: true),

        new("WPFToggleScrollbars",
            "Scrollbars Always Visible",
            "نمایش همیشگی نوارهای پیمایش",
            "Keeps scrollbars always visible instead of auto-hiding in Windows apps.",
            "نوارهای پیمایش را همیشه قابل مشاهده نگه می‌دارد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Control Panel\Accessibility", "DynamicScrollbars", "DWord", "0", "1"),
            ], []),

        new("WPFToggleHideSettingsHome",
            "Settings Home Page",
            "صفحه اصلی تنظیمات ویندوز",
            "Toggles visibility of the Home Page in the Windows Settings app.",
            "نمایش صفحه اصلی در برنامه تنظیمات ویندوز را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "SettingsPageVisibility", "String", "show:home", "hide:home"),
            ], []),

        new("WPFToggleBingSearch",
            "Start Menu Bing Search",
            "جستجوی وب Bing در منوی استارت",
            "Toggles Bing web search results inside Windows Start Menu search.",
            "نمایش نتایج جستجوی وب Bing را در منوی استارت تغییر می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", "DWord", "1", "0"),
            ], []),

        new("WPFToggleStartMenuRecommendations",
            "Start Menu Recommendations",
            "بخش پیشنهادهای منوی استارت",
            "Toggles the Recommended section in the Windows 11 Start Menu.",
            "نمایش بخش پیشنهادها را در منوی استارت ویندوز ۱۱ تغییر می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\PolicyManager\current\device\Start", "HideRecommendedSection", "DWord", "0", "1"),
                Reg("HKLM", @"SOFTWARE\Microsoft\PolicyManager\current\device\Education", "IsEducationEnvironment", "DWord", "0", "1"),
                Reg("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\Explorer", "HideRecommendedSection", "DWord", "0", "1"),
            ], []),

        new("WPFToggleStickyKeys",
            "Sticky Keys",
            "کلیدهای چسبان (Sticky Keys)",
            "Toggles Sticky Keys activation when pressing Shift five times.",
            "فعال‌سازی Sticky Keys هنگام فشردن پیاپی کلید Shift را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Control Panel\Accessibility\StickyKeys", "Flags", "String", "506", "58"),
            ], []),

        new("WPFToggleBatteryPercentage",
            "System Tray Battery Percentage",
            "نمایش درصد باتری در سینی سیستم",
            "Shows numeric battery percentage next to the battery icon on laptops.",
            "درصد عددی باتری را کنار آیکون باتری در نوار وظیفه نمایش می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "IsBatteryPercentageEnabled", "DWord", "1", "<RemoveEntry>"),
            ], []),

        new("WPFToggleTaskbarAlignment",
            "Taskbar Centered Icons",
            "آیکون‌های وسط‌چین نوار وظیفه",
            "Toggles Windows 11 taskbar alignment between centered and left-aligned.",
            "چیدمان آیکون‌های نوار وظیفه را بین وسط و چپ تغییر می‌دهد.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", "DWord", "1", "0"),
            ], []),

        new("WPFToggleTaskbarSearch",
            "Taskbar Search Icon",
            "آیکون جستجوی نوار وظیفه",
            "Toggles visibility of the Search icon on the taskbar.",
            "نمایش آیکون جستجو روی نوار وظیفه را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Search", "SearchboxTaskbarMode", "DWord", "1", "0"),
            ], []),

        new("WPFToggleTaskView",
            "Taskbar Task View Icon",
            "آیکون نمای وظایف (Task View) در نوار وظیفه",
            "Toggles visibility of the Task View button on the taskbar.",
            "نمایش دکمه Task View روی نوار وظیفه را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowTaskViewButton", "DWord", "1", "0"),
            ], []),

        new("WPFToggleWindowSnapping",
            "Window Snapping",
            "چسباندن پنجره‌ها (Window Snapping)",
            "Toggles automatic window snapping when dragging windows to screen edges.",
            "چسباندن خودکار پنجره‌ها هنگام کشیدن به لبه‌های صفحه را کنترل می‌کند.",
            TweakGroup.CustomizePreferences, TweakControlKind.Toggle, ActionReversibility.Reversible,
            [
                Reg("HKCU", @"Control Panel\Desktop", "WindowArrangementActive", "String", "1", "0"),
            ], []),

        new("WPFMultiplaneOverlay",
            "Multiplane Overlay",
            "همپوشانی چندلایه گرافیکی (Multiplane Overlay)",
            "Controls Windows Multiplane Overlay (Enabled, Disable via DWM OverlayTestMode=5, or Disable via GraphicsDrivers DisableOverlays=1). Manual tweak only.",
            "تنظیمات Multiplane Overlay کارت گرافیک را کنترل می‌کند (فقط به صورت دستی).",
            TweakGroup.CustomizePreferences, TweakControlKind.MpoSelector, ActionReversibility.Reversible,
            [
                Reg("HKLM", @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", "DWord", "5", "<RemoveEntry>"),
                Reg("HKLM", @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "DisableOverlays", "DWord", "1", "<RemoveEntry>"),
            ], [], SpecialHandlerKey: "MultiplaneOverlay", RestartRecommended: true),

        // ==================== PERFORMANCE PLANS (2) ====================
        new("WPFAddUltPerf",
            "Ultimate Performance Profile - Enable",
            "فعال کردن طرح انرژی Ultimate Performance",
            "Creates and activates the Windows Ultimate Performance power plan (recommended for desktops, not laptops on battery).",
            "طرح انرژی Ultimate Performance ویندوز را ایجاد و فعال می‌کند (مناسب سیستم‌های رومیزی).",
            TweakGroup.PerformancePlans, TweakControlKind.ActionButton, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "EnableUltimatePerformance"),

        new("WPFRemoveUltPerf",
            "Ultimate Performance Profile - Disable",
            "غیرفعال کردن طرح انرژی Ultimate Performance",
            "Switches back to Balanced power plan and removes the Ultimate Performance scheme.",
            "طرح انرژی را به حالت متعادل بازمی‌گرداند و طرح Ultimate Performance را حذف می‌کند.",
            TweakGroup.PerformancePlans, TweakControlKind.ActionButton, ActionReversibility.Reversible,
            [], [], SpecialHandlerKey: "DisableUltimatePerformance"),
    ];
}
