using Kripta.Pkcs11.Api;

namespace Kripta.Pkcs11.Tests;

public class MetricsTests
{
    [Fact]
    public void PrometheusExportContainsCountsAndNoSecrets()
    {
        var metrics = new OperationMetrics();
        metrics.Record("sign", "ok", 12.5);
        metrics.Record("sign", "rejected", 3);
        metrics.Record("encrypt", "error", 4);
        var text = metrics.Prometheus();
        Assert.Contains("kripta_up 1", text);
        Assert.Contains("kripta_operations_total{operation=\"sign\",result=\"ok\"} 1", text);
        Assert.Contains("kripta_operation_errors_total{operation=\"sign\"} 0", text);
        Assert.Contains("kripta_operation_rejections_total{operation=\"sign\"} 1", text);
        Assert.Contains("kripta_operation_errors_total{operation=\"encrypt\"} 1", text);
        Assert.DoesNotContain("PIN", text);
        Assert.DoesNotContain("api_key", text);
        var snap = System.Text.Json.JsonSerializer.Serialize(metrics.Snapshot());
        Assert.Contains("sign", snap);
        Assert.Contains("encrypt", snap);
        Assert.Contains("\"errors\":1", snap);
        Assert.Contains("\"rejections\":1", snap);
    }
}
