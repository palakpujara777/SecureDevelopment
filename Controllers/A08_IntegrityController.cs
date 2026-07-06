using Microsoft.AspNetCore.Mvc;
using OWASPDemo.Models;
using System.Text.Json;

namespace OWASPDemo.Controllers;

public class A08_IntegrityController : Controller
{
    public IActionResult Index() => View(new DeserializeViewModel());

    // VULNERABLE: Deserializes without type validation — attacker can craft malicious payloads
    [HttpPost]
    public IActionResult VulnerableDeserialize(DeserializeViewModel vm)
    {
        vm.IsVulnerable = true;
        try
        {
            // VULNERABLE: Using dynamic/object deserialization with $type — enables gadget chains
            // Real-world: Newtonsoft.Json TypeNameHandling.All allows RCE via gadget chains
            var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            var result = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(vm.JsonInput, options);

            if (result != null && result.TryGetValue("command", out var cmd))
            {
                // Simulated: in a real exploit this could execute arbitrary code
                vm.Output = $"[SIMULATED RCE] Would execute: {cmd.GetString()}\n\n" +
                            $"Parsed object: {JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true })}";
            }
            else
            {
                vm.Output = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
            }
        }
        catch (Exception ex)
        {
            vm.Error = $"Deserialization error: {ex.Message}";
        }
        return View("Index", vm);
    }

    // GENUINELY VULNERABLE (Option B): Newtonsoft with TypeNameHandling.All lets the JSON
    // pick WHICH .NET class to build via a "$type" field. Building a DemoGadget runs its
    // Cmd setter -> an OS command executes DURING deserialization. Notice: this method
    // deserializes and then does NOTHING with the object. There is no "execute" code here.
    [HttpPost]
    public IActionResult ExploitDeserialize(DeserializeViewModel vm)
    {
        vm.IsVulnerable = true;
        vm.IsRealExploit = true;
        DemoGadget.ExecutionLog = null; // reset evidence before parsing

        try
        {
            var settings = new Newtonsoft.Json.JsonSerializerSettings
            {
                TypeNameHandling = Newtonsoft.Json.TypeNameHandling.All // ← the fatal flag
            };

            // Parse the attacker JSON... and deliberately do nothing with the result.
            var obj = Newtonsoft.Json.JsonConvert.DeserializeObject(vm.JsonInput, settings);
            _ = obj; // intentionally unused — proves no "execute" code is involved

            vm.Output = DemoGadget.ExecutionLog != null
                ? "⚠️ CODE EXECUTED DURING DESERIALIZATION\n" +
                  "(The controller never read or called the object — parsing alone did this.)\n\n" +
                  DemoGadget.ExecutionLog
                : $"Deserialized to: {obj?.GetType().FullName ?? "null"} — no gadget was triggered.";
        }
        catch (Exception ex)
        {
            vm.Error = $"Deserialization error: {ex.Message}";
        }
        return View("Index", vm);
    }
}
