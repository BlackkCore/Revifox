using System.ComponentModel;
using System.Runtime.CompilerServices;
using Revifox.Core;
using Revifox.Storage;

namespace Revifox.App.Timeline;

/// <param name="findings">Current findings to place on the timeline at <paramref name="findingsAsOfUtc"/>; the App has no scan screen yet, so the real window passes none.</param>
/// <param name="degradations">Windows degradation events for "confirmed" labels; none are stored yet (the watcher does not read them), so the real window passes none.</param>
public sealed class TimelineViewModel(
    IMeasurementReader reader, IReadOnlyList<Finding>? findings = null, DateTimeOffset? findingsAsOfUtc = null, IReadOnlyList<DegradationInfo>? degradations = null)
    : INotifyPropertyChanged
{
    // Spec section 6: the median is preliminary until at least this many comparable boots exist.
    private const int ConfirmedMedianBoots = 3;

    /// <summary>How many of the newest events the list shows.</summary>
    public const int MaxListedEvents = 50;

    /// <summary>How many of the newest merged timeline entries (boots, events, step changes, findings) the list shows.</summary>
    public const int MaxListedEntries = 200;

    private TimelineState _state = TimelineState.NoWatcherRunYet;
    private IReadOnlyList<BootPoint> _points = [];
    private double? _medianSeconds;
    private bool _medianIsPreliminary;
    private LastRunHealth _lastRunHealth;
    private IReadOnlyList<TimelineEvent> _events = [];
    private IReadOnlyList<TimelineEntry> _entries = [];

    public event PropertyChangedEventHandler? PropertyChanged;

    public TimelineState State { get => _state; private set => Set(ref _state, value); }
    public IReadOnlyList<BootPoint> Points { get => _points; private set => Set(ref _points, value); }
    public double? MedianSeconds { get => _medianSeconds; private set => Set(ref _medianSeconds, value); }
    public bool MedianIsPreliminary { get => _medianIsPreliminary; private set => Set(ref _medianIsPreliminary, value); }

    /// <summary>How the last watcher run went; independent of <see cref="State"/> so a stored chart can never hide a denied or failed run.</summary>
    public LastRunHealth LastRunHealth { get => _lastRunHealth; private set => Set(ref _lastRunHealth, value); }

    /// <summary>The newest <see cref="MaxListedEvents"/> stored events, newest first (loaded whatever the state).</summary>
    public IReadOnlyList<TimelineEvent> Events { get => _events; private set => Set(ref _events, value); }

    /// <summary>The merged timeline (<see cref="TimelineModel"/>), newest first, at most <see cref="MaxListedEntries"/>; loaded whatever the state.</summary>
    public IReadOnlyList<TimelineEntry> Entries { get => _entries; private set => Set(ref _entries, value); }

    // Reader failures are deliberately not caught here; the shell decides how to present them.
    public void Load()
    {
        var lastRun = reader.GetLastRun();
        var health = reader.GetLastRunHealth();
        var boots = reader.GetBoots();
        var events = reader.GetTimelineEvents();
        // Only updates that mean the OS was being serviced count; daily Defender definition and Store app updates do not.
        var updateTimes = events.Where(e => e.Kind == TimelineEventKind.WindowsUpdateInstalled && ServicingRelevance.IsRelevant(e)).Select(e => e.TimeUtc);
        var comparable = BootSelector.SelectComparable(boots, updateTimes);

        // "No usable boots" means none stored at all: stored but non-comparable boots read as NotEnoughData, and the banner still reports the run.
        // The state follows the recorded boot-log status, not LastRunHealth: an interrupted run still recorded how the boot log went, and
        // "denied, no boots" must keep saying "run as administrator" (the interrupted note is a banner on top, see TimelineScreen).
        State =
            lastRun is null ? TimelineState.NoWatcherRunYet
            : lastRun.BootPerfStatus == SourceStatus.AccessDenied && boots.Count == 0 ? TimelineState.NeedsAdminRun
            : lastRun.BootPerfStatus != SourceStatus.Ok && boots.Count == 0 ? TimelineState.LogUnavailable
            : comparable.Count == 0 ? TimelineState.NotEnoughData
            : TimelineState.Ready;
        LastRunHealth = health;
        Events = [.. events.OrderByDescending(e => e.TimeUtc).Take(MaxListedEvents)];
        // Newest first: a step marker (placed right after the boot that started it) therefore reads above that boot.
        Entries = [.. TimelineModel.Build(new TimelineInput(boots, events, degradations, findings, findingsAsOfUtc)).Reverse().Take(MaxListedEntries)];

        var seconds = comparable.Select(b => b.TotalMs!.Value / 1000.0).ToList();
        var ready = State == TimelineState.Ready;
        Points = ready ? comparable.Select((b, i) => new BootPoint(b.BootTimeUtc.ToLocalTime().DateTime, seconds[i])).ToList() : [];
        MedianSeconds = ready ? Stats.Median(seconds) : null;
        MedianIsPreliminary = ready && comparable.Count < ConfirmedMedianBoots;
    }

    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        // Points is a fresh list on every Load, so reference inequality always notifies for it.
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
