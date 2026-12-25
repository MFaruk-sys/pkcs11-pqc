using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Kripta.Pkcs11.Api;

/// <summary>In-process operation counters. Labels never include secrets or payloads.</summary>
public sealed class OperationMetrics
{
    private readonly ConcurrentDictionary<string, OpStats> _ops = new(StringComparer.Ordinal);
    private long _errors;
    private long _rejections;
    private long _total;

    public DateTimeOffset StartedAt { get; } = DateTimeOffset.UtcNow;

    public void Record(string operation, string result, double milliseconds)
    {
        var stats = _ops.GetOrAdd(operation, _ => new OpStats());
        stats.Add(result, milliseconds);
        Interlocked.Increment(ref _total);
        if (IsRejection(result)) Interlocked.Increment(ref _rejections);
        else if (result is not "ok") Interlocked.Increment(ref _errors);
    }

    public object Snapshot()
    {
        var ops = _ops.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => kv.Value.ToDto(kv.Key)).ToArray();
        var total = Interlocked.Read(ref _total);
        var errors = Interlocked.Read(ref _errors);
        var rejections = Interlocked.Read(ref _rejections);
        return new
        {
            startedAt = StartedAt,
            uptimeSeconds = (DateTimeOffset.UtcNow - StartedAt).TotalSeconds,
            operations = total,
            errors,
            rejections,
            errorRate = total == 0 ? 0 : (double)errors / total,
            rejectionRate = total == 0 ? 0 : (double)rejections / total,
            byOperation = ops
        };
    }

    public string Prometheus()
    {
        var sb = new StringBuilder();
        sb.AppendLine("# HELP kripta_up API process is running.");
        sb.AppendLine("# TYPE kripta_up gauge");
        sb.AppendLine("kripta_up 1");
        sb.AppendLine("# HELP kripta_uptime_seconds Seconds since the API process started.");
        sb.AppendLine("# TYPE kripta_uptime_seconds gauge");
        sb.AppendLine("kripta_uptime_seconds " + (DateTimeOffset.UtcNow - StartedAt).TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture));
        sb.AppendLine("# HELP kripta_operations_total Completed API operations.");
        sb.AppendLine("# TYPE kripta_operations_total counter");
        sb.AppendLine("# HELP kripta_operation_errors_total Operations that failed with a real error.");
        sb.AppendLine("# TYPE kripta_operation_errors_total counter");
        sb.AppendLine("# HELP kripta_operation_rejections_total Validation and negative-test rejections.");
        sb.AppendLine("# TYPE kripta_operation_rejections_total counter");
        sb.AppendLine("# HELP kripta_operation_duration_milliseconds_sum Sum of operation latency.");
        sb.AppendLine("# TYPE kripta_operation_duration_milliseconds_sum counter");
        sb.AppendLine("# HELP kripta_operation_duration_milliseconds_count Count of timed operations.");
        sb.AppendLine("# TYPE kripta_operation_duration_milliseconds_count counter");
        foreach (var (name, stats) in _ops.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            var snap = stats.Read();
            var op = Escape(name);
            sb.AppendLine($"kripta_operations_total{{operation=\"{op}\",result=\"ok\"}} {snap.Ok}");
            sb.AppendLine($"kripta_operations_total{{operation=\"{op}\",result=\"error\"}} {snap.Errors}");
            sb.AppendLine($"kripta_operations_total{{operation=\"{op}\",result=\"rejected\"}} {snap.Rejections}");
            sb.AppendLine($"kripta_operation_errors_total{{operation=\"{op}\"}} {snap.Errors}");
            sb.AppendLine($"kripta_operation_rejections_total{{operation=\"{op}\"}} {snap.Rejections}");
            sb.AppendLine($"kripta_operation_duration_milliseconds_sum{{operation=\"{op}\"}} {snap.SumMs.ToString("0.###", CultureInfo.InvariantCulture)}");
            sb.AppendLine($"kripta_operation_duration_milliseconds_count{{operation=\"{op}\"}} {snap.Count}");
        }
        return sb.ToString();
    }

    private static bool IsRejection(string result) => result is "rejected" or "not-found";

    private static string Escape(string value) => value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);

    private sealed class OpStats
    {
        private long _ok;
        private long _errors;
        private long _rejections;
        private long _count;
        private double _sum;
        private double _max;
        private readonly object _gate = new();

        public void Add(string result, double milliseconds)
        {
            if (result is "ok") Interlocked.Increment(ref _ok);
            else if (IsRejection(result)) Interlocked.Increment(ref _rejections);
            else Interlocked.Increment(ref _errors);
            Interlocked.Increment(ref _count);
            lock (_gate)
            {
                _sum += milliseconds;
                if (milliseconds > _max) _max = milliseconds;
            }
        }

        public (long Ok, long Errors, long Rejections, long Count, double SumMs, double MaxMs) Read()
        {
            lock (_gate) return (Interlocked.Read(ref _ok), Interlocked.Read(ref _errors), Interlocked.Read(ref _rejections), Interlocked.Read(ref _count), _sum, _max);
        }

        public object ToDto(string operation)
        {
            var snap = Read();
            return new
            {
                operation,
                ok = snap.Ok,
                errors = snap.Errors,
                rejections = snap.Rejections,
                count = snap.Count,
                errorRate = snap.Count == 0 ? 0 : (double)snap.Errors / snap.Count,
                rejectionRate = snap.Count == 0 ? 0 : (double)snap.Rejections / snap.Count,
                avgMs = snap.Count == 0 ? 0 : snap.SumMs / snap.Count,
                maxMs = snap.MaxMs
            };
        }
    }
}

public readonly struct MetricTimer
{
    private readonly OperationMetrics _metrics;
    private readonly string _operation;
    private readonly Stopwatch _watch;

    public MetricTimer(OperationMetrics metrics, string operation)
    {
        _metrics = metrics;
        _operation = operation;
        _watch = Stopwatch.StartNew();
    }

    public double ElapsedMs => _watch.Elapsed.TotalMilliseconds;

    public void Complete(string result) => _metrics.Record(_operation, result, _watch.Elapsed.TotalMilliseconds);
}
