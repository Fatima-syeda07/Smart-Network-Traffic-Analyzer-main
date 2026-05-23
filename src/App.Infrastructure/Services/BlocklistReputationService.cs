using System.Net;
using SmartNetworkTrafficAnalyzer.Core.Abstractions;
using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Infrastructure.Services;

/// <summary>
/// Checks IP reputation against a CIDR-based blocklist loaded from disk.
/// </summary>
public sealed class BlocklistReputationService : IReputationService
{
    private readonly ILoggingService _logger;
    private readonly List<(IPAddress Network, int Prefix)> _cidrs;

    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    private const string BlocklistDirectoryName = "data";
    private const string BlocklistFileName = "blocklist.txt";
    private const string NoMatchMessage = "No match";
    private const string CidrMatchMessage = "CIDR match";
    private const string BlocklistNotFoundWarningFormat = "Blocklist file not found: {FilePath}";
    private const string InvalidCidrWarningFormat = "Invalid CIDR entry in blocklist: {CidrEntry}";
    private const string LoadedCidrsInfoFormat = "Loaded {Count} CIDR entries from blocklist";

    public BlocklistReputationService(ILoggingService logger)
        : this(logger, Path.Combine(AppContext.BaseDirectory, BlocklistDirectoryName, BlocklistFileName))
    {
    }

    public BlocklistReputationService(ILoggingService logger, string dataPath)
    {
        _logger = logger;
        _cidrs = LoadBlocklist(dataPath);
    }

    public Task<Reputation> CheckAsync(string ip, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ip);
        ct.ThrowIfCancellationRequested();

        // ==================== REFACTORING TECHNIQUE 2: Rename ====================
        // `level` → `riskLevel`
        RiskLevel riskLevel = DetermineRiskLevel(ip);

        var sources = new Dictionary<string, string>
        {
            ["Blocklist"] = riskLevel == RiskLevel.High ? CidrMatchMessage : NoMatchMessage
        };

        return Task.FromResult(new Reputation(ip, riskLevel, sources, DateTimeOffset.UtcNow));
    }

    // ==================== REFACTORING TECHNIQUE 3: Replace Temp with Query ====================
    // Pehle temporary variable `level` tha, ab method `DetermineRiskLevel` hai.
    private RiskLevel DetermineRiskLevel(string ip)
    {
        if (!IPAddress.TryParse(ip, out var ipAddress))
            return RiskLevel.Clean;

        // ==================== REFACTORING TECHNIQUE 4: Extract Method (IsIpBlocked) ====================
        return IsIpBlocked(ipAddress) ? RiskLevel.High : RiskLevel.Clean;
    }

    // Extract Method: CIDR matching logic alag kiya
    private bool IsIpBlocked(IPAddress ipAddress)
    {
        // ==================== REFACTORING TECHNIQUE 5: Convert Loops to LINQ ====================
        // Pehle foreach loop tha, ab LINQ Any() se badal diya.
        return _cidrs.Any(cidr => CidrMatcher.IsInCidr(ipAddress, cidr.Network, cidr.Prefix));
    }

    private List<(IPAddress Network, int Prefix)> LoadBlocklist(string path)
    {
        var cidrs = new List<(IPAddress, int)>();

        if (!File.Exists(path))
        {
            // Introduce Constant ka istemal
            var warning = BlocklistNotFoundWarningFormat.Replace("{FilePath}", path);
            _logger.Warn(warning);
            return cidrs;
        }

        foreach (var line in File.ReadAllLines(path))
        {
            var trimmed = line.Trim();
            if (string.IsNullOrWhiteSpace(trimmed) || trimmed.StartsWith('#'))
                continue;

            if (CidrMatcher.TryParseCidr(trimmed, out var network, out var prefix))
            {
                cidrs.Add((network, prefix));
            }
            else
            {
                var invalidWarning = InvalidCidrWarningFormat.Replace("{CidrEntry}", trimmed);
                _logger.Warn(invalidWarning);
            }
        }

        var loadedMessage = LoadedCidrsInfoFormat.Replace("{Count}", cidrs.Count.ToString());
        _logger.Info(loadedMessage);
        return cidrs;
    }
}

/// <summary>
/// Utility class for CIDR matching operations.
/// </summary>
internal static class CidrMatcher
{
    public static bool TryParseCidr(string cidr, out IPAddress network, out int prefix)
    {
        network = IPAddress.None;
        prefix = 0;
        var parts = cidr.Split('/');
        return parts.Length == 2
            && IPAddress.TryParse(parts[0], out network!)
            && int.TryParse(parts[1], out prefix)
            && prefix is >= 0 and <= 128;
    }

    public static bool IsInCidr(IPAddress addr, IPAddress network, int prefix)
    {
        var addrBytes = addr.GetAddressBytes();
        var netBytes = network.GetAddressBytes();
        if (addrBytes.Length != netBytes.Length)
            return false;

        int fullBytes = prefix / 8;
        int remainingBits = prefix % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (addrBytes[i] != netBytes[i])
                return false;
        }

        if (remainingBits == 0)
            return true;

        int mask = (byte)~(0xFF >> remainingBits);
        return (addrBytes[fullBytes] & mask) == (netBytes[fullBytes] & mask);
    }
}
