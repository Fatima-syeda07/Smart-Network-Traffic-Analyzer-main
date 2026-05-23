using SmartNetworkTrafficAnalyzer.Core.Abstractions;
using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Infrastructure.Services;

/// <summary>
/// Aggregates reputation results from multiple providers, returning the highest risk level found.
/// </summary>
public sealed class AggregatedReputationService : IReputationService
{
    private readonly IReadOnlyList<IReputationService> _providers;
    private readonly ILoggingService _logger;

    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    // Log message format ko constant mein rakh diya.
    private const string ProviderFailureLogFormat = "Reputation provider {ProviderName} failed for {Ip}: {ErrorMessage}";

    public AggregatedReputationService(IEnumerable<IReputationService> providers, ILoggingService logger)
    {
        _providers = providers.ToList().AsReadOnly();
        _logger = logger;
    }

    public async Task<Reputation> CheckAsync(string ip, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ip);

        // ==================== REFACTORING TECHNIQUE 2: Rename ====================
        // `best` to `highestRiskLevel`, `notes` → `sourceNotes`, `last` → `latestCheckTime`
        RiskLevel highestRiskLevel = RiskLevel.Clean;
        var sourceNotes = new Dictionary<string, string>();
        DateTimeOffset latestCheckTime = DateTimeOffset.MinValue;

        foreach (var provider in _providers)
        {
            // ==================== REFACTORING TECHNIQUE 3: Extract Method ====================
            // Har provider ki processing ko naye method mein daal diya.
            var (riskLevel, notesFromProvider, lastChecked) = await ProcessProviderAsync(provider, ip, ct);

            if (riskLevel > highestRiskLevel)
                highestRiskLevel = riskLevel;

            foreach (var note in notesFromProvider)
                sourceNotes[note.Key] = note.Value;

            if (lastChecked > latestCheckTime)
                latestCheckTime = lastChecked;
        }

        // ==================== REFACTORING TECHNIQUE 4: Extract Method (CreateReputation) ====================
        return CreateReputation(ip, highestRiskLevel, sourceNotes, latestCheckTime);
    }

    // Extract Method: Ek provider ko process karna
    private async Task<(RiskLevel RiskLevel, Dictionary<string, string> Notes, DateTimeOffset LastChecked)> ProcessProviderAsync(
        IReputationService provider,
        string ip,
        CancellationToken ct)
    {
        try
        {
            var result = await provider.CheckAsync(ip, ct);

            // Provider ke type name ko prefix ke tor par notes mein add karna
            var prefixedNotes = new Dictionary<string, string>();
            foreach (var kv in result.Sources)
            {
                prefixedNotes[$"{provider.GetType().Name}:{kv.Key}"] = kv.Value;
            }

            return (result.RiskLevel, prefixedNotes, result.LastChecked);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Introduce Constant se banaya gaya log message use ho raha hai.
            var logMessage = ProviderFailureLogFormat
                .Replace("{ProviderName}", provider.GetType().Name)
                .Replace("{Ip}", ip)
                .Replace("{ErrorMessage}", ex.Message);
            _logger.Warn(logMessage);

            // Failure case mein koi note nahi, default risk level Clean, aur current time
            return (RiskLevel.Clean, new Dictionary<string, string>(), DateTimeOffset.UtcNow);
        }
    }

    // Extract Method: Final Reputation object banana
    private static Reputation CreateReputation(
        string ip,
        RiskLevel highestRiskLevel,
        Dictionary<string, string> sourceNotes,
        DateTimeOffset latestCheckTime)
    {
        var finalLastChecked = (latestCheckTime == DateTimeOffset.MinValue)
            ? DateTimeOffset.UtcNow
            : latestCheckTime;

        return new Reputation(ip, highestRiskLevel, sourceNotes, finalLastChecked);
    }
}
