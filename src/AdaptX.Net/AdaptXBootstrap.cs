/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace AdaptX.Net;

/// <summary>
/// Bootstrap discovery: resolves seed nodes for WAN.
/// Priority order: DNS SRV → HTTP → manual Seeds list.
/// Results are merged (all discovered seeds are added).
/// </summary>
internal static class AdaptXBootstrap
{
    private static readonly HttpClient Http = new();

    /// <summary>
    /// Resolves seed endpoints from all configured sources.
    /// </summary>
    public static async Task<List<IPEndPoint>> ResolveAsync(
        AdaptXNodeOptions options,
        CancellationToken ct = default)
    {
        var result = new List<IPEndPoint>();

        // 0. Seed domain: HTTP-first discovery (GET /seeds.json → real IP:port)
        // Shared hosting (MonsterASP) uses random UDP ports, so DNS A record + fixed port
        // won't work. HTTP GET on port 80/443 always works and returns actual endpoint.
        if (!string.IsNullOrWhiteSpace(options.SeedDomain))
        {
            bool httpResolved = false;
            try
            {
                string url = $"http://{options.SeedDomain}/seeds.json";
                using var httpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                httpCts.CancelAfter(TimeSpan.FromSeconds(15));
                string json = await Http.GetStringAsync(url, httpCts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                foreach (var element in doc.RootElement.EnumerateArray())
                {
                    string? entry = element.GetString();
                    if (string.IsNullOrWhiteSpace(entry)) continue;
                    int colon = entry.LastIndexOf(':');
                    if (colon < 0) continue;
                    string host = entry[..colon];
                    if (!int.TryParse(entry[(colon + 1)..], out int port)) continue;
                    if (IPAddress.TryParse(host, out var ip))
                    {
                        var ep = new IPEndPoint(ip, port);
                        if (!result.Any(r => r.Address.Equals(ep.Address) && r.Port == ep.Port))
                            result.Add(ep);
                        httpResolved = true;
                    }
                }
            }
            catch { /* HTTP failure — fall through to DNS */ }

            // Fallback: DNS A record + default port (only if HTTP failed)
            if (!httpResolved)
            {
                try
                {
                    IPAddress[] addrs = await Dns.GetHostAddressesAsync(options.SeedDomain, ct)
                                                 .ConfigureAwait(false);
                    foreach (var ip in addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork))
                    {
                        var ep = new IPEndPoint(ip, options.SeedPort);
                        if (!result.Any(r => r.Address.Equals(ep.Address) && r.Port == ep.Port))
                            result.Add(ep);
                    }
                }
                catch { /* DNS failure is non-fatal */ }
            }
        }

        // 1. Manual seeds (always included)
        result.AddRange(options.Seeds);

        // 2. DNS SRV lookup: _adaptx._udp.<DnsSrvDomain>
        if (!string.IsNullOrWhiteSpace(options.DnsSrvDomain))
        {
            try
            {
                var dnsSrv = await ResolveDnsSrvAsync(options.DnsSrvDomain,
                    options.DnsBootstrapTimeout, ct).ConfigureAwait(false);
                foreach (var ep in dnsSrv)
                {
                    if (!result.Any(r => r.Address.Equals(ep.Address) && r.Port == ep.Port))
                        result.Add(ep);
                }
            }
            catch { /* DNS failure is non-fatal */ }
        }

        // 3. HTTP fallback
        if (!string.IsNullOrWhiteSpace(options.HttpBootstrapUrl))
        {
            try
            {
                var httpSeeds = await ResolveHttpAsync(options.HttpBootstrapUrl,
                    options.HttpBootstrapTimeout, ct).ConfigureAwait(false);
                foreach (var ep in httpSeeds)
                {
                    if (!result.Any(r => r.Address.Equals(ep.Address) && r.Port == ep.Port))
                        result.Add(ep);
                }
            }
            catch { /* HTTP failure is non-fatal */ }
        }

        return result;
    }

    /// <summary>
    /// DNS SRV lookup for _adaptx._udp.&lt;domain&gt;.
    /// Falls back to A/AAAA if no SRV records found.
    /// </summary>
    private static async Task<List<IPEndPoint>> ResolveDnsSrvAsync(
        string domain, TimeSpan timeout, CancellationToken ct)
    {
        var result = new List<IPEndPoint>();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        // .NET does not have built-in SRV lookup, so we query via DNS TXT as workaround.
        // Real SRV parsing requires raw DNS (port 53). We use a lightweight approach:
        // Try SRV via Dns.GetHostAddresses with constructed name, then parse ports from TXT.
        // For production, replace with DnsClient NuGet or raw UDP DNS query.

        string srvName = $"_adaptx._udp.{domain}";
        try
        {
            // Attempt direct SRV-style A record lookup (works if host = seed-N.domain)
            IPAddress[] addrs = await Dns.GetHostAddressesAsync(srvName, cts.Token)
                                         .ConfigureAwait(false);
            foreach (var ip in addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork))
            {
                result.Add(new IPEndPoint(ip, 40000)); // default port
            }
        }
        catch
        {
            // Try plain domain as fallback (e.g. "seeds.myapp.com" → A record)
            try
            {
                IPAddress[] addrs = await Dns.GetHostAddressesAsync(domain, cts.Token)
                                             .ConfigureAwait(false);
                foreach (var ip in addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork))
                {
                    result.Add(new IPEndPoint(ip, 40000));
                }
            }
            catch { }
        }

        return result;
    }

    /// <summary>
    /// HTTP bootstrap: GET url → JSON array ["ip:port", ...].
    /// </summary>
    private static async Task<List<IPEndPoint>> ResolveHttpAsync(
        string url, TimeSpan timeout, CancellationToken ct)
    {
        var result = new List<IPEndPoint>();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        string json = await Http.GetStringAsync(url, cts.Token).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(json);

        foreach (var element in doc.RootElement.EnumerateArray())
        {
            string? entry = element.GetString();
            if (string.IsNullOrWhiteSpace(entry)) continue;

            int colon = entry.LastIndexOf(':');
            if (colon < 0) continue;

            string host = entry[..colon];
            if (!int.TryParse(entry[(colon + 1)..], out int port)) continue;

            if (IPAddress.TryParse(host, out var ip))
            {
                result.Add(new IPEndPoint(ip, port));
            }
            else
            {
                try
                {
                    IPAddress[] addrs = await Dns.GetHostAddressesAsync(host, cts.Token)
                                                 .ConfigureAwait(false);
                    foreach (var a in addrs.Where(x => x.AddressFamily == AddressFamily.InterNetwork))
                    {
                        result.Add(new IPEndPoint(a, port));
                    }
                }
                catch { }
            }
        }

        return result;
    }
}
