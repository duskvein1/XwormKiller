using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace WormKiller;

internal static class DomainFirewall
{
    internal static string Normalize(string text)
    {
        string host = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(text.Trim().TrimEnd('.')).ToLowerInvariant();
        if (!host.Contains('.') || host.Length > 253 || IPAddress.TryParse(host, out _) ||
            !Regex.IsMatch(host, @"^[a-z0-9.-]+$") || Uri.CheckHostName(host) != UriHostNameType.Dns)
            throw new ArgumentException("اكتب اسم نطاق محدد دون مسار أو نجمة.");
        return host;
    }

    // Use Windows Firewall dynamic keywords so DNS changes can follow the name.
    // The validated hostname is passed as data, never interpolated into a command.
    const string Script = """
        $ErrorActionPreference = 'Stop'
        Import-Module "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\NetSecurity\NetSecurity.psd1"
        $site = $env:XWK_SITE
        $name = 'XwormKiller.Domain.' + $site
        $group = 'XwormKiller DNS'
        $rules = @(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)
        if ($env:XWK_OPERATION -eq 'remove') {
            if ($rules.Count -ne 1 -or $rules[0].Group -ne $group) { throw 'No matching XwormKiller rule' }
            $id = $rules[0].Description
            $keyword = Get-NetFirewallDynamicKeywordAddress -Id $id
            if ($keyword.Keyword -ne $site) { throw 'Keyword mismatch' }
            Remove-NetFirewallRule -Name $name
            Remove-NetFirewallDynamicKeywordAddress -Id $id
        } else {
            if ($rules.Count) { throw 'Rule already exists' }
            $id = '{' + [guid]::NewGuid().ToString() + '}'
            New-NetFirewallDynamicKeywordAddress -Id $id -Keyword $site -AutoResolve $true | Out-Null
            try {
                New-NetFirewallRule -Name $name -DisplayName $name -Group $group -Description $id -Direction Outbound -Action Block -RemoteDynamicKeywordAddresses $id | Out-Null
            } catch {
                Remove-NetFirewallDynamicKeywordAddress -Id $id
                throw
            }
        }
        """;

    internal static async Task Change(string host, bool add)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true,
            WorkingDirectory = Environment.SystemDirectory
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-Command", Script }) psi.ArgumentList.Add(arg);
        psi.Environment["XWK_SITE"] = Normalize(host);
        psi.Environment["XWK_OPERATION"] = add ? "add" : "remove";
        using var p = Process.Start(psi);
        var err = p.StandardError.ReadToEndAsync();
        var exit = p.WaitForExitAsync();
        if (await Task.WhenAny(exit, Task.Delay(30000)) != exit && !p.HasExited)
        {
            p.Kill();
            throw new TimeoutException("راجع القاعدة في جدار حماية Windows.");
        }
        if (p.ExitCode != 0) throw new InvalidOperationException("تعذّر تغيير قاعدة النطاق. تحقق من دعم Windows لقواعد DNS الديناميكية.\n" + await err);
    }
}
