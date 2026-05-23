using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SmartNetworkTrafficAnalyzer.Core.Abstractions;
using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Infrastructure.Services;

/// <summary>
/// Rich anomaly detector that keeps short-term history per destination to surface contextual alerts.
/// </summary>
public sealed class AnomalyDetectionService : IAnomalyDetectionService
{
    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    // All magic numbers converted to named constants
    private static readonly TimeSpan HistoryWindow = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RecentWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan DormantWindow = TimeSpan.FromHours(12);

    // Traffic thresholds in bytes
    private const long ExfiltrationThresholdBytes = 150_000_000;      // 150 MB
    private const long HighVolumeThresholdBytes = 50_000_000;         // 50 MB
    private const long SignificantBytesForNewDest = 5_000_000;        // 5 MB
    private const long ModerateBytesForNewDest = 2_000_000;           // 2 MB
    private const long LowBytesForDormant = 1_000_000;                // 1 MB
    private const long HighSystemProcessBytes = 10_000_000;           // 10 MB
    private const long AfterHoursBytesThreshold = 1_000_000;          // 1 MB
    private const long WindowBytesThreshold = 200_000_000;            // 200 MB in history window

    // Count thresholds
    private const int RapidConnectionsHigh = 20;      // connections in 30 seconds
    private const int RapidConnectionsMedium = 10;
    private const int Connections5MinHigh = 200;
    private const int MinHistoricalConnectionsForAverage = 5;
    private const int MinProcessesForManyUnknown = 3;
    private const int MaxConnectionsForInfrequent = 3;

    // Ratio thresholds for volume anomaly
    private const double HighVolumeRatio = 6.0;
    private const double MediumVolumeRatio = 3.0;

    // Port sets
    private static readonly HashSet<int> HistoricallySuspiciousPorts = new() { 6667, 6697, 1337, 31337, 4444, 5555, 9050, 9051 };
    private static readonly HashSet<int> PotentiallyDangerousPorts = new() { 23, 135, 139, 445, 1433, 3306, 3389 };
    private static readonly string[] SuspiciousProcessNameTokens = { "unknown", "temp", ".tmp", "svchost", "powershell", "cmd" };

    // ==================== REFACTORING TECHNIQUE 2: Rename ====================
    // Field name changed from _destinations to _destinationStats for clarity
    private readonly ConcurrentDictionary<string, DestinationStats> _destinationStats = new(StringComparer.Ordinal);

    public void RecordConnection(string remoteIp, string processName, int port, long bytesOut, DateTime connectionTime)
    {
        var stats = _destinationStats.GetOrAdd(remoteIp, _ => new DestinationStats(connectionTime));
        stats.AddSample(processName, port, bytesOut, connectionTime);
    }

    public Task<SecurityAlert[]> CheckAnomaliesAsync(
        string remoteIp,
        string processName,
        int port,
        long bytesOut,
        DateTime connectionTime,
        CancellationToken ct = default)
    {
        if (ct.IsCancellationRequested)
            return Task.FromCanceled<SecurityAlert[]>(ct);

        var alerts = new List<SecurityAlert>();
        var snapshot = _destinationStats.TryGetValue(remoteIp, out var stats)
            ? stats.Snapshot(connectionTime)
            : (DestinationSnapshot?)null;

        // ==================== REFACTORING TECHNIQUE 3: Extract Method ====================
        // Each anomaly check extracted to its own method
        AnalyzeVolumeAnomaly(snapshot, bytesOut, remoteIp, processName, alerts);
        AnalyzeBurstAnomaly(snapshot, remoteIp, processName, port, alerts);
        AnalyzeNewOrDormantDestination(snapshot, remoteIp, processName, port, bytesOut, connectionTime, alerts);
        AnalyzeProcessAnomaly(processName, remoteIp, bytesOut, snapshot, alerts);
        AnalyzePortAnomaly(port, remoteIp, processName, alerts);
        AnalyzeAfterHoursActivity(connectionTime, bytesOut, remoteIp, processName, alerts);

        return Task.FromResult(alerts.ToArray());
    }

    // ==================== REFACTORING TECHNIQUE 4: Replace Temp with Query ====================
    // (Indirectly used: temporary variables like 'ratio' are computed inline or via small expressions)
    // The method below uses constants instead of magic numbers.

    #region Extracted Analysis Methods

    private void AnalyzeVolumeAnomaly(DestinationSnapshot? snapshot, long bytesOut, string ip, string process, List<SecurityAlert> alerts)
    {
        if (bytesOut > ExfiltrationThresholdBytes)
        {
            alerts.Add(CreateAlert(AlertType.VolumeAnomaly, RiskLevel.High, "Suspected exfiltration",
                $"{bytesOut / 1_000_000d:F1} MB sent to {ip}", ip, process));
        }
        else if (bytesOut > HighVolumeThresholdBytes)
        {
            alerts.Add(CreateAlert(AlertType.VolumeAnomaly, RiskLevel.Medium, "High data volume",
                $"{bytesOut / 1_000_000d:F1} MB sent to {ip}", ip, process));
        }

        if (snapshot is { TotalConnections: >= MinHistoricalConnectionsForAverage, AverageBytes: > 0 })
        {
            double ratio = bytesOut / snapshot.Value.AverageBytes;
            if (ratio >= HighVolumeRatio)
            {
                alerts.Add(CreateAlert(AlertType.VolumeAnomaly, RiskLevel.High, "Unusual spike",
                    $"{process} sends {ratio:F1}x above average", ip, process));
            }
            else if (ratio >= MediumVolumeRatio)
            {
                alerts.Add(CreateAlert(AlertType.VolumeAnomaly, RiskLevel.Medium, "Volume above history",
                    $"{ratio:F1}x above normal average", ip, process));
            }
        }

        if (snapshot is { WindowBytes: > WindowBytesThreshold })
        {
            alerts.Add(CreateAlert(AlertType.VolumeAnomaly, RiskLevel.High, "High cumulative rate",
                $"{snapshot.Value.WindowBytes / 1_000_000d:F1} MB sent in last 15 minutes", ip, process));
        }
    }

    private void AnalyzeBurstAnomaly(DestinationSnapshot? snapshot, string ip, string process, int port, List<SecurityAlert> alerts)
    {
        if (snapshot is null)
            return;

        if (snapshot.Value.Connections30s >= RapidConnectionsHigh)
        {
            alerts.Add(CreateAlert(AlertType.RapidConnections, RiskLevel.High, "Suspicious rapid connections",
                $"{snapshot.Value.Connections30s} connections to {ip} in 30s", ip, process));
        }
        else if (snapshot.Value.Connections30s >= RapidConnectionsMedium)
        {
            alerts.Add(CreateAlert(AlertType.RapidConnections, RiskLevel.Medium, "Connection burst",
                $"{snapshot.Value.Connections30s} recent attempts on port {port}", ip, process));
        }

        if (snapshot.Value.Connections5Min >= Connections5MinHigh)
        {
            alerts.Add(CreateAlert(AlertType.PortScanning, RiskLevel.High, "Scan-like activity",
                $"{snapshot.Value.Connections5Min} connections in 5 minutes", ip, process));
        }
    }

    private void AnalyzeNewOrDormantDestination(
        DestinationSnapshot? snapshot,
        string ip,
        string process,
        int port,
        long bytesOut,
        DateTime connectionTime,
        List<SecurityAlert> alerts)
    {
        if (snapshot is null)
        {
            if (bytesOut > SignificantBytesForNewDest)
            {
                alerts.Add(CreateAlert(AlertType.UnknownDestination, RiskLevel.Medium, "New destination with high volume",
                    $"First significant communication to {ip}", ip, process));
            }
            else
            {
                alerts.Add(CreateAlert(AlertType.UnknownDestination, RiskLevel.Low, "New destination",
                    $"First observed communication to {ip}:{port}", ip, process));
            }
            return;
        }

        if (snapshot.Value.TotalConnections <= MaxConnectionsForInfrequent && bytesOut > ModerateBytesForNewDest)
        {
            alerts.Add(CreateAlert(AlertType.UnknownDestination, RiskLevel.Medium, "Infrequent destination",
                $"Only {snapshot.Value.TotalConnections} historical connections", ip, process));
        }

        if ((connectionTime - snapshot.Value.LastSeen) > DormantWindow && bytesOut > LowBytesForDormant)
        {
            alerts.Add(CreateAlert(AlertType.UnknownDestination, RiskLevel.Medium, "Unexpected reactivation",
                $"No activity since {snapshot.Value.LastSeen:g}", ip, process));
        }

        if (snapshot.Value.TotalConnections >= MinHistoricalConnectionsForAverage &&
            !snapshot.Value.Processes.Any(p => p.Equals(process, StringComparison.OrdinalIgnoreCase)))
        {
            alerts.Add(CreateAlert(AlertType.SuspiciousProcess, RiskLevel.Low, "New process for this IP",
                $"{process} never contacted {ip} before", ip, process));
        }
    }

    private void AnalyzeProcessAnomaly(string processName, string ip, long bytesOut, DestinationSnapshot? snapshot, List<SecurityAlert> alerts)
    {
        if (IsSuspiciousProcessName(processName))
        {
            alerts.Add(CreateAlert(AlertType.SuspiciousProcess, RiskLevel.Medium, "Potentially compromised process",
                $"{processName} communicates with {ip}", ip, processName));
        }

        if (IsCriticalSystemProcess(processName) && bytesOut > HighSystemProcessBytes)
        {
            alerts.Add(CreateAlert(AlertType.SuspiciousProcess, RiskLevel.High, "Unusual system process activity",
                $"{processName} exfiltrating {bytesOut / 1_000_000d:F1} MB", ip, processName));
        }

        // ==================== REFACTORING TECHNIQUE 5: Convert Loops to LINQ ====================
        // Replaced foreach loop with LINQ Any()
        if (snapshot is { TotalConnections: >= Connections5MinHigh, Processes.Count: >= MinProcessesForManyUnknown } &&
            snapshot.Value.Processes.Any(p => string.Equals(p, "unknown", StringComparison.OrdinalIgnoreCase)))
        {
            alerts.Add(CreateAlert(AlertType.SuspiciousProcess, RiskLevel.Low, "IP contacted by multiple unknown processes",
                "Several unknown processes reach this IP", ip, processName));
        }
    }

    private void AnalyzePortAnomaly(int port, string ip, string process, List<SecurityAlert> alerts)
    {
        if (HistoricallySuspiciousPorts.Contains(port))
        {
            alerts.Add(CreateAlert(AlertType.PortScanning, RiskLevel.High, "Historically malicious port",
                $"Outbound traffic on port {port}", ip, process));
        }
        else if (PotentiallyDangerousPorts.Contains(port))
        {
            alerts.Add(CreateAlert(AlertType.PortScanning, RiskLevel.Medium, "Potentially dangerous port",
                $"Outbound connection on port {port}", ip, process));
        }
    }

    private void AnalyzeAfterHoursActivity(DateTime timestamp, long bytesOut, string ip, string process, List<SecurityAlert> alerts)
    {
        if (!IsOffHours(timestamp))
            return;

        if (bytesOut > AfterHoursBytesThreshold)
        {
            alerts.Add(CreateAlert(AlertType.UnknownDestination, RiskLevel.Low, "After‑hours activity",
                $"{bytesOut / 1_000_000d:F1} MB transferred to {ip} at night", ip, process));
        }
    }

    #endregion

    // Helper methods (some have inline LINQ - Technique 5 also applies here)
    private static bool IsOffHours(DateTime timestamp) => timestamp.Hour < 6 || timestamp.Hour >= 22;

    // ==================== REFACTORING TECHNIQUE 5 (also): Convert Loops to LINQ ====================
    private static bool IsSuspiciousProcessName(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return true;
        var lowered = processName.ToLowerInvariant();
        // Original foreach loop replaced with LINQ Any()
        return SuspiciousProcessNameTokens.Any(token => lowered.Contains(token));
    }

    private static bool IsCriticalSystemProcess(string processName)
    {
        return processName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("services.exe", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase)
            || processName.Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static SecurityAlert CreateAlert(AlertType type, RiskLevel severity, string title, string description, string ip, string process)
        => new(type, severity, title, description, DateTime.UtcNow, ip, process);

    // ==================== REFACTORING TECHNIQUE 6: Extract Class ====================
    // (DestinationStats and DestinationSnapshot already exist as inner classes;
    //  they were not extracted further as they are tightly coupled, but constants are used inside)

    private readonly struct DestinationSnapshot
    {
        public DestinationSnapshot(double averageBytes, long windowBytes, int totalConnections, DateTime firstSeen, DateTime lastSeen, int connections5Min, int connections30s, IReadOnlyCollection<int> ports, IReadOnlyCollection<string> processes)
        {
            AverageBytes = averageBytes;
            WindowBytes = windowBytes;
            TotalConnections = totalConnections;
            FirstSeen = firstSeen;
            LastSeen = lastSeen;
            Connections5Min = connections5Min;
            Connections30s = connections30s;
            Ports = ports;
            Processes = processes;
        }
        public double AverageBytes { get; }
        public long WindowBytes { get; }
        public int TotalConnections { get; }
        public DateTime FirstSeen { get; }
        public DateTime LastSeen { get; }
        public int Connections5Min { get; }
        public int Connections30s { get; }
        public IReadOnlyCollection<int> Ports { get; }
        public IReadOnlyCollection<string> Processes { get; }
    }

    private sealed class DestinationStats
    {
        private readonly object _gate = new();
        private readonly LinkedList<DateTime> _connectionTimes = new();
        private readonly LinkedList<(DateTime Timestamp, long Bytes)> _volumeWindow = new();
        private readonly HashSet<int> _ports = new();
        private readonly HashSet<string> _processes = new(StringComparer.OrdinalIgnoreCase);
        private long _windowBytes;

        public DestinationStats(DateTime timestamp)
        {
            FirstSeen = timestamp;
            LastSeen = timestamp;
        }

        public long TotalBytes { get; private set; }
        public int TotalConnections { get; private set; }
        public DateTime FirstSeen { get; private set; }
        public DateTime LastSeen { get; private set; }

        public void AddSample(string processName, int port, long bytes, DateTime timestamp)
        {
            lock (_gate)
            {
                if (FirstSeen == default)
                    FirstSeen = timestamp;
                LastSeen = timestamp;
                TotalConnections++;
                TotalBytes += bytes;
                _ports.Add(port);
                _processes.Add(processName);

                _connectionTimes.AddLast(timestamp);
                _volumeWindow.AddLast((timestamp, bytes));
                _windowBytes += bytes;

                Trim(timestamp);
            }
        }

        public DestinationSnapshot Snapshot(DateTime reference)
        {
            lock (_gate)
            {
                Trim(reference);
                // Use constants HistoryWindow, RecentWindow, BurstWindow
                var recentCut = reference - RecentWindow;
                var burstCut = reference - BurstWindow;
                // LINQ Count used (Technique 5)
                int connections5Min = _connectionTimes.Count(ts => ts >= recentCut);
                int connections30s = _connectionTimes.Count(ts => ts >= burstCut);
                double avg = TotalConnections == 0 ? 0 : (double)TotalBytes / TotalConnections;

                return new DestinationSnapshot(
                    avg, _windowBytes, TotalConnections, FirstSeen, LastSeen,
                    connections5Min, connections30s,
                    _ports.ToArray(), _processes.ToArray());
            }
        }

        private void Trim(DateTime reference)
        {
            var cutoff = reference - HistoryWindow;
            while (_connectionTimes.First is { Value: var ts } && ts < cutoff)
                _connectionTimes.RemoveFirst();

            while (_volumeWindow.First is { Value: var entry } && entry.Timestamp < cutoff)
            {
                _windowBytes -= entry.Bytes;
                _volumeWindow.RemoveFirst();
            }
        }
    }
}
