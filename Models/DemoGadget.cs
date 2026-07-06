using System.Diagnostics;
using System.Runtime.InteropServices;

namespace OWASPDemo.Models;

// ⚠️ INTENTIONALLY DANGEROUS — teaching "gadget" for the A08 deserialization demo.
//
// The whole point: the Cmd property SETTER runs an OS command. When Newtonsoft.Json
// (configured with TypeNameHandling.All) rebuilds this object from attacker JSON, it
// calls this setter automatically — so code executes DURING deserialization itself.
// The controller never has to read the object or call anything. Parsing IS the exploit.
public class DemoGadget
{
    // Evidence bucket. The demo reads this AFTER deserialization purely to prove
    // that code already ran — it does NOT use the deserialized object to do so.
    public static string? ExecutionLog;

    private string _cmd = string.Empty;
    public string Cmd
    {
        get => _cmd;
        set
        {
            _cmd = value;
            ExecutionLog = Run(value); // <-- fires the instant Newtonsoft sets this property
        }
    }

    private static string Run(string command)
    {
        try
        {
            var isWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            var psi = new ProcessStartInfo
            {
                FileName = isWindows ? "cmd.exe" : "/bin/sh",
                Arguments = isWindows ? $"/c {command}" : $"-c \"{command}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(5000);
            return $"$ {command}\n{output}".Trim();
        }
        catch (Exception ex)
        {
            return $"$ {command}\n[error] {ex.Message}";
        }
    }
}
