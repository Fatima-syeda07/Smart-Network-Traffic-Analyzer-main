using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SmartNetworkTrafficAnalyzer.Core.Abstractions;
using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Infrastructure.Services;

/// <summary>
/// Orchestrates the full security analysis pipeline including all detection services.
/// </summary>
public sealed class SimpleSecurityAnalysisService : ISecurityAnalysisService
{
    private readonly IIPCategorizationService _categorization;
    private readonly ISecurityScoringService _scoring;
    private readonly IAnomalyDetectionService _anomalyDetection;
    private readonly IThreatIntelligenceService _threatIntel;
    private readonly IBeaconingDetector _beaconing;
    private readonly IProcessIntegrityAnalyzer _processIntegrity;
    private readonly INetworkBaselineService _networkBaseline;
    private readonly IOpenThreatFeedService? _openThreatFeed;

    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    private const string DefaultNoIntelMessage = "No information known";
    private const string DefaultNoAlertMessage = "No alert";
    private const string IntelSeparator = " | ";
    private const string SummarySeparator = " | ";

    public SimpleSecurityAnalysisService(
        IIPCategorizationService categorization,
        ISecurityScoringService scoring,
        IAnomalyDetectionService anomalyDetection,
        IThreatIntelligenceService threatIntel,
        IBeaconingDetector beaconing,
        IProcessIntegrityAnalyzer processIntegrity,
        INetworkBaselineService networkBaseline,
        IOpenThreatFeedService? openThreatFeed = null)
    {
        _categorization = categorization;
        _scoring = scoring;
        _anomalyDetection = anomalyDetection;
        _threatIntel = threatIntel;
        _beaconing = beaconing;
        _processIntegrity = processIntegrity;
        _networkBaseline = networkBaseline;
        _openThreatFeed = openThreatFeed;
    }

    public async Task<SecurityAnalysisResult> AnalyzeConnectionAsync(
        string remoteIp,
        string processName,
        int port,
        long bytesOut,
        DateTime connectionTime,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        // ==================== REFACTORING TECHNIQUE 2: Rename ====================
        // Variable names made more explicit (e.g., 'category' stays, but intel vars renamed)

        // Phase 1: Categorize IP
        var ipCategory = await _categorization.CategorizeAsync(remoteIp, ct).ConfigureAwait(false);

        // Phase 2: Anomaly detection
        _anomalyDetection.RecordConnection(remoteIp, processName, port, bytesOut, connectionTime);
        var anomalyAlerts = await _anomalyDetection.CheckAnomaliesAsync(remoteIp, processName, port, bytesOut, connectionTime, ct)
            .ConfigureAwait(false);

        // Phase 3: Beaconing detection
        _beaconing.RecordConnection(remoteIp, processName, connectionTime);
        var beaconingAlerts = await _beaconing.DetectBeaconingAsync(remoteIp, ct).ConfigureAwait(false);

        // Phase 4: Network baseline analysis
        _networkBaseline.RecordSample(processName, remoteIp, port, bytesOut, connectionTime);
        var baselineAlerts = await _networkBaseline.EvaluateAsync(processName, remoteIp, port, bytesOut, connectionTime, ct)
            .ConfigureAwait(false);

        // Phase 5: Process integrity analysis
        var processAlerts = await _processIntegrity.AnalyzeProcessAsync(processName, 0, remoteIp, ct).ConfigureAwait(false);

        // ==================== REFACTORING TECHNIQUE 3: Extract Method ====================
        // Merge alerts logic extracted to separate method
        var allAlerts = MergeAlerts(anomalyAlerts, beaconingAlerts, baselineAlerts, processAlerts);

        // Phase 6: Security scoring
        var scoringContext = new SecurityScoringContext(remoteIp, processName, port, bytesOut);
        var securityScore = await _scoring.CalculateScoreAsync(scoringContext, ipCategory, allAlerts, ct).ConfigureAwait(false);

        // Phase 7: Threat intelligence (local + open feed)
        var localThreatIntel = await _threatIntel.LookupAsync(remoteIp, ct).ConfigureAwait(false);
        var openFeedIntel = await FetchOpenFeedIntelAsync(remoteIp, ct).ConfigureAwait(false);

        // ==================== REFACTORING TECHNIQUE 4: Replace Temp with Query ====================
        // Combined intel now computed via method call instead of temp variable
        var combinedIntel = GetCombinedIntel(localThreatIntel, openFeedIntel);

        var summary = BuildSummary(ipCategory, securityScore, allAlerts, combinedIntel);

        return new SecurityAnalysisResult(ipCategory, securityScore, allAlerts, summary, combinedIntel);
    }

    // ==================== REFACTORING TECHNIQUE 3 (continued): Extract Method ====================
    private static SecurityAlert[] MergeAlerts(
        SecurityAlert[] anomalyAlerts,
        SecurityAlert[] beaconingAlerts,
        SecurityAlert[] baselineAlerts,
        SecurityAlert[] processAlerts)
    {
        // ==================== REFACTORING TECHNIQUE 5: Convert Loops to LINQ ====================
        // Original loop replaced with LINQ GroupBy + Select + OrderBy + ToArray
        var allAlerts = anomalyAlerts
            .Concat(beaconingAlerts)
            .Concat(baselineAlerts)
            .Concat(processAlerts)
            .GroupBy(alert => (alert.Type, alert.Title))
            .Select(group => group.OrderByDescending(a => a.Severity).First())
            .ToArray();

        return allAlerts;
    }

    private async Task<string?> FetchOpenFeedIntelAsync(string ip, CancellationToken ct)
    {
        if (_openThreatFeed == null)
            return null;

        try
        {
            return await _openThreatFeed.CheckIpAsync(ip, ct).ConfigureAwait(false);
        }
        catch
        {
            // Non-critical: don't fail the analysis if the feed is down
            return null;
        }
    }

    // ==================== REFACTORING TECHNIQUE 4: Replace Temp with Query ====================
    private static string? GetCombinedIntel(string? localIntel, string? openFeedIntel)
    {
        if (string.IsNullOrWhiteSpace(localIntel) && string.IsNullOrWhiteSpace(openFeedIntel))
            return null;
        if (string.IsNullOrWhiteSpace(openFeedIntel))
            return localIntel;
        if (string.IsNullOrWhiteSpace(localIntel))
            return openFeedIntel;
        return $"{localIntel}{IntelSeparator}{openFeedIntel}";
    }

    private static string BuildSummary(IPCategory category, SecurityScore score, SecurityAlert[] alerts, string? threatIntel)
    {
        // ==================== REFACTORING TECHNIQUE 5 (also): Convert Loops to LINQ ====================
        // Original loop to concatenate alert titles replaced with LINQ
        var severityText = alerts.Length == 0
            ? DefaultNoAlertMessage
            : string.Join(", ", alerts.Select(a => a.Title));

        var intelText = string.IsNullOrWhiteSpace(threatIntel) ? DefaultNoIntelMessage : threatIntel;

        return $"{category.Name}{SummarySeparator}Score {score.Value}/100{SummarySeparator}{severityText}{SummarySeparator}{intelText}";
    }
}
