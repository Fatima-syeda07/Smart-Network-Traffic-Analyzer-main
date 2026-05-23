using SmartNetworkTrafficAnalyzer.Core.Models;

namespace SmartNetworkTrafficAnalyzer.Core.Abstractions;

/// <summary>
/// Checks IP reputation against blocklists and threat feeds.
/// </summary>
public interface IReputationService
{
    // ==================== REFACTORING TECHNIQUE 1: Rename ====================
    // Parameter name changed from 'ip' to 'ipAddress' for better clarity.
    // ==================== REFACTORING TECHNIQUE 2: XML Comment Improvement ====================
    /// <summary>
    /// Asynchronously checks the reputation of the given IP address.
    /// </summary>
    /// <param name="ipAddress">The IPv4 or IPv6 address to check.</param>
    /// <param name="cancellationToken">Cancellation token for the async operation.</param>
    /// <returns>A <see cref="Reputation"/> object containing risk level and source information.</returns>
    Task<Reputation> CheckAsync(string ipAddress, CancellationToken cancellationToken);
}
