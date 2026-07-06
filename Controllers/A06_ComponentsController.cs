using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;
using OWASPDemo.Models;
using System.Diagnostics;
using System.Text;

namespace OWASPDemo.Controllers;

public class A06_ComponentsController : Controller
{
    public IActionResult Index()
    {
        var vm = new ComponentsViewModel
        {
            VulnerablePackages = new List<VulnerablePackage>
            {
                new() {
                    Name = "Newtonsoft.Json",
                    InstalledVersion = "9.0.1",
                    SafeVersion = "13.0.3",
                    CVE = "CVE-2024-21907",
                    Severity = "High",
                    Description = "Improper handling of exceptional conditions allows DoS via specially crafted JSON."
                },
                new() {
                    Name = "System.Text.Encodings.Web",
                    InstalledVersion = "4.5.0",
                    SafeVersion = "8.0.0",
                    CVE = "CVE-2021-26701",
                    Severity = "Critical",
                    Description = "Remote code execution vulnerability in .NET Core and .NET 5."
                },
                new() {
                    Name = "Microsoft.AspNetCore.Http",
                    InstalledVersion = "2.1.0",
                    SafeVersion = "8.0.0",
                    CVE = "CVE-2019-0815",
                    Severity = "Medium",
                    Description = "Denial of service when processing specially crafted HTTP/2 requests."
                },
                new() {
                    Name = "log4net",
                    InstalledVersion = "2.0.8",
                    SafeVersion = "2.0.15",
                    CVE = "CVE-2018-1285",
                    Severity = "Critical",
                    Description = "XML external entity injection (Log4Shell equivalent for .NET)."
                },
                new() {
                    Name = "SolarWinds.Orion.Core",
                    InstalledVersion = "2020.2.0",
                    SafeVersion = "2020.2.6",
                    CVE = "CVE-2020-10148",
                    Severity = "Critical",
                    Description = "SolarWinds supply-chain backdoor — SUNBURST malware injected via update."
                }
            }
        };
        return View(vm);
    }

    // ── INSECURE DESERIALIZATION DEMO (Newtonsoft.Json 9.0.1) ──────────────────
    // Shows WHY an outdated/misused component is dangerous: TypeNameHandling.All lets
    // the incoming JSON decide which .NET type to construct via a "$type" field.

    public IActionResult Deserialize() =>
        View(new DeserializeViewModel { JsonInput = GadgetPayload });

    // VULNERABLE: TypeNameHandling.All — the attacker, not the app, picks the type to build.
    // Try the pre-filled gadget below.
    [HttpPost]
    public IActionResult DeserializeVulnerable(DeserializeViewModel vm)
    {
        vm.IsVulnerable = true;
        try
        {
            // VULNERABLE: honoring "$type" from untrusted input enables gadget-chain RCE.
            // NOTE: we deserialize into `object`, so the attacker's root $type — not our Order —
            // decides what actually gets built.
            var settings = new JsonSerializerSettings
            {
                TypeNameHandling = TypeNameHandling.All
            };
            var obj = JsonConvert.DeserializeObject<object>(vm.JsonInput, settings);

            var sb = new StringBuilder();
            sb.AppendLine($"App expected type : {typeof(Order).FullName}");
            sb.AppendLine($"Attacker built    : {obj?.GetType().FullName ?? "null"}");

            // The attacker forced us to construct a launchable process descriptor.
            // Executing it = arbitrary command execution on the server (RCE).
            if (obj is ProcessStartInfo psi)
            {
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;

                using var proc = Process.Start(psi)!;
                var output = proc.StandardOutput.ReadToEnd();
                if (string.IsNullOrWhiteSpace(output)) output = proc.StandardError.ReadToEnd();
                proc.WaitForExit(5000);

                sb.AppendLine();
                sb.AppendLine($"[RCE] Server executed: {psi.FileName} {psi.Arguments}");
                sb.AppendLine($"[RCE] Command output:");
                sb.AppendLine(output.Trim());
            }

            vm.Output = sb.ToString();
        }
        catch (Exception ex)
        {
            // Even a failure proves the flaw: Newtonsoft TRIED to load the attacker's type.
            vm.Error =
                "Newtonsoft honored the attacker-controlled $type and attempted to load it:\n" +
                ex.Message;
        }
        return View("Deserialize", vm);
    }

    // What the application *expects* to receive.
    private class Order
    {
        public int Id { get; set; }
        public string Product { get; set; } = string.Empty;
        public int Quantity { get; set; }
    }

    // What the attacker actually sends — $type forces the app to build a ProcessStartInfo
    // (resolves on net8.0), which the controller then executes → arbitrary command on the server.
    private const string GadgetPayload = @"{
  ""$type"": ""System.Diagnostics.ProcessStartInfo, System.Diagnostics.Process"",
  ""FileName"": ""cmd.exe"",
  ""Arguments"": ""/c whoami""
}";
}
