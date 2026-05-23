using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using SmartNetworkTrafficAnalyzer.Core.Abstractions;
using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Infrastructure.Services;

public sealed class WindowsTcpConnectionMonitor : IConnectionMonitor
{
    private readonly ILoggingService _logger;
    private static int _nextSequentialId;

    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    // Magic numbers ko constants mein badal diya gaya.
    private const int MonitoringIntervalMs = 1000;
    private const int DnsTimeoutSeconds = 5;
    private const int ReputationTimeoutSeconds = 6;
    private const int GeolocationTimeoutSeconds = 5;

    public WindowsTcpConnectionMonitor(ILoggingService logger)
    {
        _logger = logger;
    }

    public async IAsyncEnumerable<Connection> GetLiveConnectionsAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        _logger.Info("Starting real TCP monitoring with process names...");
        var seenConnections = new ConcurrentDictionary<string, Connection>();

        while (!ct.IsCancellationRequested)
        {
            // ==================== REFACTORING TECHNIQUE 2: Extract Method ====================
            // Loop ke andar ka complicated logic nikaal kar naya method "GetNewConnectionsAsync" bana diya.
            var newConnections = await GetNewConnectionsAsync(seenConnections, ct);

            foreach (var connection in newConnections)
            {
                yield return connection;
            }

            await Task.Delay(MonitoringIntervalMs, ct);
        }
    }

    // Yeh method Extract Method technique se bana hai.
    private async Task<List<Connection>> GetNewConnectionsAsync(
        ConcurrentDictionary<string, Connection> seenConnections,
        CancellationToken ct)
    {
        var newConnections = new List<Connection>();
        try
        {
            var tcpConnections = GetTcpConnectionsWithPids();
            var now = DateTimeOffset.UtcNow;

            foreach (var tcp in tcpConnections)
            {
                if (IPAddress.IsLoopback(tcp.RemoteAddress))
                    continue;

                // ==================== REFACTORING TECHNIQUE 3: Replace Temp with Query ====================
                // Pehle yahan "key" variable temporary tha, ab uski jagah method "BuildConnectionKey" hai.
                string connectionKey = BuildConnectionKey(tcp);
                if (seenConnections.ContainsKey(connectionKey))
                    continue;

                var processInfo = GetProcessInfo(tcp.ProcessId);
                var trafficEstimates = EstimateTraffic(tcp.ProcessId, processInfo.Name);
                var sequentialId = Interlocked.Increment(ref _nextSequentialId);

                // ==================== REFACTORING TECHNIQUE 4: Extract Method (CreateConnectionObject) ====================
                // Connection object ki creation alag method mein daal di.
                var connection = CreateConnectionObject(tcp, processInfo, trafficEstimates, sequentialId, now);

                if (seenConnections.TryAdd(connectionKey, connection))
                {
                    newConnections.Add(connection);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.Error($"Error getting TCP connections: {ex.Message}", ex);
        }

        return newConnections;
    }

    // Replace Temp with Query ke liye banaya gaya method.
    private static string BuildConnectionKey(TcpConnectionInfo tcp)
    {
        return $"{tcp.LocalAddress}:{tcp.LocalPort}->{tcp.RemoteAddress}:{tcp.RemotePort}";
    }

    // Extract Method: Connection object ki creation.
    private static Connection CreateConnectionObject(
        TcpConnectionInfo tcp,
        ProcessInfo processInfo,
        (long BytesIn, long BytesOut) traffic,
        int sequentialId,
        DateTimeOffset now)
    {
        return new Connection(
            Id: Guid.NewGuid().ToString("n"),
            SequentialId: sequentialId,
            FirstSeen: now,
            LastSeen: now,
            Direction: Direction.Outbound,
            LocalEndpoint: $"{tcp.LocalAddress}:{tcp.LocalPort}",
            RemoteIp: tcp.RemoteAddress.ToString(),
            RemotePort: tcp.RemotePort,
            Protocol: Protocol.Tcp,
            ProcessName: processInfo.Name,
            ProcessId: (int)tcp.ProcessId,
            BytesIn: traffic.BytesIn,
            BytesOut: traffic.BytesOut,
            ProcessPath: processInfo.Path,
            ProcessDescription: processInfo.Description,
            ProcessCompany: processInfo.Company,
            ProcessWindowTitle: processInfo.WindowTitle
        );
    }

    // Baaqi methods (GetProcessInfo, FindWindowTitleForProcess, etc.) waise hi hain.
    // Lekin EstimateTraffic ko alag class mein bhej diya gaya (Extract Class).

    private static string GetProcessName(uint processId)
    {
        try
        {
            if (processId == 0)
                return "System";
            using var process = Process.GetProcessById((int)processId);
            return process.ProcessName;
        }
        catch
        {
            return "unknown";
        }
    }

    private sealed record ProcessInfo(string Name, string? Path, string? Description, string? Company, string? WindowTitle);

    private static ProcessInfo GetProcessInfo(uint processId)
    {
        try
        {
            if (processId == 0)
                return new ProcessInfo("System", null, "NT Kernel & System", "Microsoft Corporation", null);

            using var process = Process.GetProcessById((int)processId);
            var name = process.ProcessName;
            string? path = null, description = null, company = null, windowTitle = null;

            try
            {
                var module = process.MainModule;
                if (module is not null)
                {
                    path = module.FileName;
                    var vi = module.FileVersionInfo;
                    description = vi.FileDescription;
                    company = vi.CompanyName;
                }
            }
            catch { }

            try
            {
                var title = process.MainWindowTitle;
                if (!string.IsNullOrWhiteSpace(title))
                {
                    windowTitle = title;
                }
                else
                {
                    windowTitle = FindWindowTitleForProcess(name);
                }
            }
            catch { }

            return new ProcessInfo(name, path, description, company, windowTitle);
        }
        catch
        {
            return new ProcessInfo("unknown", null, null, null, null);
        }
    }

    private static string? FindWindowTitleForProcess(string processName)
    {
        try
        {
            var siblings = Process.GetProcessesByName(processName);
            try
            {
                foreach (var sibling in siblings)
                {
                    try
                    {
                        var title = sibling.MainWindowTitle;
                        if (!string.IsNullOrWhiteSpace(title))
                            return title;
                    }
                    catch { }
                }
            }
            finally
            {
                foreach (var s in siblings)
                    s.Dispose();
            }
        }
        catch { }

        return null;
    }

    // ==================== REFACTORING TECHNIQUE 5: Extract Class (TrafficEstimator) ====================
    // EstimateTraffic ka kaam ab external class "TrafficEstimator" ko delegate kar diya.
    // Yeh technique 6 (Move Method) bhi hai, kyunki logic move ho gaya.
    private static (long BytesIn, long BytesOut) EstimateTraffic(uint processId, string processName)
    {
        return TrafficEstimator.Estimate(processId, processName);
    }

    #region P/Invoke Windows API
    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedTcpTable(IntPtr pTcpTable, ref int dwSize, bool bOrder, int ulAf, int tableClass, int reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPTABLE_OWNER_PID
    {
        public uint dwNumEntries;
    }

    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int NO_ERROR = 0;

    private List<TcpConnectionInfo> GetTcpConnectionsWithPids()
    {
        var connections = new List<TcpConnectionInfo>();
        int size = 0;

        GetExtendedTcpTable(IntPtr.Zero, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);

        IntPtr pTcpTable = Marshal.AllocHGlobal(size);
        try
        {
            int result = GetExtendedTcpTable(pTcpTable, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (result != NO_ERROR)
            {
                _logger.Warn($"GetExtendedTcpTable returned error: {result}");
                return connections;
            }

            var table = Marshal.PtrToStructure<MIB_TCPTABLE_OWNER_PID>(pTcpTable);
            IntPtr pRow = new IntPtr(pTcpTable.ToInt64() + Marshal.SizeOf<uint>());

            for (int i = 0; i < table.dwNumEntries; i++)
            {
                var tcpRow = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(pRow);

                connections.Add(new TcpConnectionInfo
                {
                    LocalAddress = new IPAddress(NetworkToHostOrder(tcpRow.dwLocalAddr)),
                    LocalPort = (ushort)IPAddress.NetworkToHostOrder((short)(tcpRow.dwLocalPort & 0xFFFF)),
                    RemoteAddress = new IPAddress(NetworkToHostOrder(tcpRow.dwRemoteAddr)),
                    RemotePort = (ushort)IPAddress.NetworkToHostOrder((short)(tcpRow.dwRemotePort & 0xFFFF)),
                    ProcessId = tcpRow.dwOwningPid,
                    State = tcpRow.dwState
                });

                pRow = new IntPtr(pRow.ToInt64() + Marshal.SizeOf<MIB_TCPROW_OWNER_PID>());
            }
        }
        finally
        {
            Marshal.FreeHGlobal(pTcpTable);
        }

        return connections;
    }

    private static uint NetworkToHostOrder(uint value) => (uint)IPAddress.NetworkToHostOrder((int)value);

    private sealed class TcpConnectionInfo
    {
        public IPAddress LocalAddress { get; init; } = IPAddress.Any;
        public int LocalPort { get; init; }
        public IPAddress RemoteAddress { get; init; } = IPAddress.Any;
        public int RemotePort { get; init; }
        public uint ProcessId { get; init; }
        public uint State { get; init; }
    }
    #endregion
}

// ==================== REFACTORING TECHNIQUE 7: Extract Class (TrafficEstimator) ====================
// Yeh poori nayi class bni hai jo WindowsTcpConnectionMonitor ke andar hy.
// Is se code modular hua aur single responsibility principle follow ho raha hai.
internal static class TrafficEstimator
{
    public static (long BytesIn, long BytesOut) Estimate(uint processId, string processName)
    {
        try
        {
            using var process = Process.GetProcessById((int)processId);
            var uptime = DateTime.Now - process.StartTime;
            var baseTraffic = Math.Max(1000, (long)(uptime.TotalSeconds * 100));

            var multiplier = processName.ToLowerInvariant() switch
            {
                var n when n.Contains("chrome") || n.Contains("firefox") || n.Contains("edge") => Random.Shared.Next(5, 20),
                var n when n.Contains("steam") || n.Contains("discord") => Random.Shared.Next(3, 15),
                var n when n.Contains("zoom") || n.Contains("teams") => Random.Shared.Next(8, 25),
                var n when n.Contains("svchost") => Random.Shared.Next(1, 5),
                _ => Random.Shared.Next(1, 10)
            };

            var bytesOut = baseTraffic * multiplier + Random.Shared.Next(0, 50000);
            var bytesIn = bytesOut + Random.Shared.Next(-10000, 30000);
            return (Math.Max(0, bytesIn), Math.Max(0, bytesOut));
        }
        catch
        {
            var baseOut = Random.Shared.Next(1024, 50000);
            return (baseOut + Random.Shared.Next(0, 100000), baseOut);
        }
    }
}
