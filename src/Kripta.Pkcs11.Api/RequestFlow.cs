using System.Collections.Concurrent;
using System.Text.Json;
using System.Threading.Channels;

namespace Kripta.Pkcs11.Api;

public sealed record FlowEvent(
    string Id,
    string Operation,
    string? Algorithm,
    string Family,
    string Phase,
    string Target,
    double? LatencyMs,
    string? Result);

/// <summary>Fan-out of live API operations for the console request-flow diagram. No secrets or payloads.</summary>
public sealed class RequestFlow
{
    private readonly ConcurrentDictionary<Guid, Channel<FlowEvent>> _subscribers = new();

    public ChannelReader<FlowEvent> Subscribe(Guid id)
    {
        var channel = Channel.CreateBounded<FlowEvent>(new BoundedChannelOptions(64)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });
        _subscribers[id] = channel;
        return channel.Reader;
    }

    public void Unsubscribe(Guid id)
    {
        if (_subscribers.TryRemove(id, out var channel)) channel.Writer.TryComplete();
    }

    public void Publish(FlowEvent ev)
    {
        foreach (var channel in _subscribers.Values)
        {
            channel.Writer.TryWrite(ev);
        }
    }

    public static string FamilyOf(string operation, string? algorithm)
    {
        if (operation.StartsWith("payment", StringComparison.Ordinal) || operation is "cvv" or "pvv" or "dukpt" or "pin-block" or "pin-translate" or "payment-health")
        {
            return "payment";
        }
        if (algorithm is null) return "system";
        if (algorithm.StartsWith("ML-", StringComparison.Ordinal) || algorithm.StartsWith("SLH-", StringComparison.Ordinal)) return "pqc";
        return "classic";
    }

    public static string TargetOf(string family) => family == "payment" ? "payshield" : "softhsm";

    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public static string Serialize(FlowEvent ev) => JsonSerializer.Serialize(ev, Json);
}
