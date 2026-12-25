using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Kripta.Pkcs11;

public sealed record AuditEvent(
    DateTimeOffset Timestamp,
    string Actor,
    string Operation,
    string? KeyLabel,
    string Result,
    string CorrelationId,
    string PrevHash,
    string Hash);

/// <summary>Append-only SHA-256 hash chain. Never records key material, PINs, or payloads.</summary>
public sealed class AuditLog
{
    private readonly string _path;
    private readonly object _gate = new();
    private string _prev = new string('0', 64);

    public AuditLog(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        if (File.Exists(path))
        {
            foreach (var line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var ev = JsonSerializer.Deserialize<AuditEvent>(line);
                if (ev is not null) _prev = ev.Hash;
            }
        }
    }

    public AuditEvent Append(string actor, string operation, string? keyLabel, string result, string correlationId)
    {
        lock (_gate)
        {
            var ts = DateTimeOffset.UtcNow;
            var payload = $"{ts:O}|{actor}|{operation}|{keyLabel}|{result}|{correlationId}|{_prev}";
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
            var ev = new AuditEvent(ts, actor, operation, keyLabel, result, correlationId, _prev, hash);
            File.AppendAllText(_path, JsonSerializer.Serialize(ev) + Environment.NewLine);
            _prev = hash;
            return ev;
        }
    }

    public IReadOnlyList<AuditEvent> ReadAll()
    {
        if (!File.Exists(_path)) return [];
        return File.ReadLines(_path)
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => JsonSerializer.Deserialize<AuditEvent>(l)!)
            .ToArray();
    }

    public IReadOnlyList<AuditEvent> Query(string? label, string? operation, string? result, string? correlationId, DateTimeOffset? from, DateTimeOffset? to, string? text, int take = 200)
    {
        IEnumerable<AuditEvent> rows = ReadAll();
        if (!string.IsNullOrWhiteSpace(label)) rows = rows.Where(e => string.Equals(e.KeyLabel, label, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(operation)) rows = rows.Where(e => e.Operation.Contains(operation, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(result)) rows = rows.Where(e => string.Equals(e.Result, result, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(correlationId)) rows = rows.Where(e => e.CorrelationId.Contains(correlationId, StringComparison.OrdinalIgnoreCase));
        if (from is not null) rows = rows.Where(e => e.Timestamp >= from);
        if (to is not null) rows = rows.Where(e => e.Timestamp <= to);
        if (!string.IsNullOrWhiteSpace(text))
        {
            rows = rows.Where(e =>
                e.Operation.Contains(text, StringComparison.OrdinalIgnoreCase)
                || (e.KeyLabel?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false)
                || e.Result.Contains(text, StringComparison.OrdinalIgnoreCase)
                || e.CorrelationId.Contains(text, StringComparison.OrdinalIgnoreCase)
                || e.Actor.Contains(text, StringComparison.OrdinalIgnoreCase));
        }
        return rows.TakeLast(Math.Clamp(take, 1, 500)).ToArray();
    }

    public (bool Ok, string? Error) Verify()
    {
        var prev = new string('0', 64);
        var i = 0;
        foreach (var ev in ReadAll())
        {
            i++;
            if (ev.PrevHash != prev) return (false, $"chain break at entry {i}");
            var payload = $"{ev.Timestamp:O}|{ev.Actor}|{ev.Operation}|{ev.KeyLabel}|{ev.Result}|{ev.CorrelationId}|{ev.PrevHash}";
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(hash), Convert.FromHexString(ev.Hash)))
            {
                return (false, $"hash mismatch at entry {i}");
            }
            prev = ev.Hash;
        }
        return (true, null);
    }
}
