using System.Net.Http.Json;
using SmartNetworkTrafficAnalyzer.Core.Abstractions;
using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Infrastructure.Services;

/// <summary>
/// Geolocation service using the free ip-api.com endpoint.
/// Rate-limited to 45 requests/minute on the free tier.
/// </summary>
public sealed class IpApiGeoService : IGeoService
{
    private readonly HttpClient _http;
    private readonly ILoggingService _logger;

    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    // Hardcoded strings aur numbers ko constants mein convert kiya.
    private const string IpApiBaseUrl = "http://ip-api.com/json/";
    private const string IpApiFields = "status,message,country,city,as,isp,query";
    private const int HttpTimeoutSeconds = 5;

    // Success status string
    private const string ApiSuccessStatus = "success";

    public IpApiGeoService(HttpClient httpClient, ILoggingService logger)
    {
        _http = httpClient;
        _http.Timeout = TimeSpan.FromSeconds(HttpTimeoutSeconds); // Constant use kiya
        _logger = logger;
    }

    public async Task<GeoInfo> LookupAsync(string ip, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ip);

        try
        {
            // ==================== REFACTORING TECHNIQUE 2: Extract Method (BuildUrl) ====================
            string url = BuildGeoApiUrl(ip);

            var response = await _http.GetFromJsonAsync<IpApiResponse>(url, ct);

            // ==================== REFACTORING TECHNIQUE 3: Extract Method (ProcessResponse) ====================
            return ProcessResponse(ip, response);
        }
        catch (HttpRequestException ex)
        {
            // ==================== REFACTORING TECHNIQUE 4: Extract Method (CreateFallbackGeoInfo) ====================
            _logger.Warn($"Geo lookup HTTP error for {ip}: {ex.Message}");
            return CreateFallbackGeoInfo(ip, "HTTP error");
        }
        catch (TaskCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException ex)
        {
            _logger.Warn($"Geo lookup timeout for {ip}: {ex.Message}");
            return CreateFallbackGeoInfo(ip, "Timeout");
        }
    }

    // Extract Method: URL banana
    private static string BuildGeoApiUrl(string ip)
    {
        return $"{IpApiBaseUrl}{ip}?fields={IpApiFields}";
    }

    // Extract Method: API response ko process karna aur GeoInfo banana
    private GeoInfo ProcessResponse(string ip, IpApiResponse? response)
    {
        // ==================== REFACTORING TECHNIQUE 5: Rename ====================
        // `res` → `response`, `msg` → `errorMessage`, `asn` → `autonomousSystemNumber`
        if (response is null || !string.Equals(response.status, ApiSuccessStatus, StringComparison.OrdinalIgnoreCase))
        {
            string errorMessage = response?.message ?? "Unknown error";
            _logger.Warn($"ip-api.com lookup failed for {ip}: {errorMessage}");
            return CreateFallbackGeoInfo(ip, "API error");
        }

        string? autonomousSystemNumber = string.IsNullOrWhiteSpace(response.@as) ? null : response.@as;
        string? internetProvider = string.IsNullOrWhiteSpace(response.isp) ? null : response.isp;

        return new GeoInfo(
            ip,
            response.country,
            response.city,
            autonomousSystemNumber,
            internetProvider,
            DateTimeOffset.UtcNow);
    }

    // Extract Method: Error case mein fallback GeoInfo banana (code duplication hatane ke liye)
    private static GeoInfo CreateFallbackGeoInfo(string ip, string reason)
    {
        // Reason parameter abhi sirf logging ke liye rakha hai, GeoInfo mein nahi jaata.
        // Agar future mein reason store karna ho toh easy hoga.
        return new GeoInfo(ip, null, null, null, null, DateTimeOffset.UtcNow);
    }

    // Record definition unchanged
    private sealed record IpApiResponse(
        string status,
        string? message,
        string? country,
        string? city,
        string? @as,
        string? isp,
        string query
    );
}
