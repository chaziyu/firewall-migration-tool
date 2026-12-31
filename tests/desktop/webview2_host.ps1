param(
    [Parameter(Mandatory)][string]$Sdk,
    [Parameter(Mandatory)][string]$Profile,
    [Parameter(Mandatory)][int]$Port,
    [Parameter(Mandatory)][string]$StopFile,
    [string]$Url = "about:blank"
)

$ErrorActionPreference = 'Stop'
$lib = Join-Path $Sdk 'lib/net462'
$core = Join-Path $lib 'Microsoft.Web.WebView2.Core.dll'
$forms = Join-Path $lib 'Microsoft.Web.WebView2.WinForms.dll'
$env:PATH = "$(Join-Path $Sdk 'build/native/x64');$env:PATH"
Add-Type -Path $core
Add-Type -Path $forms
Add-Type -ReferencedAssemblies @('System', 'System.Core', 'System.Drawing', 'System.Windows.Forms', $core, $forms) -TypeDefinition @'
using System;
using System.IO;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

public static class DesktopWebViewHost {
    [STAThread]
    public static void Run(string profile, int port, string stopFile, string url) {
        Application.EnableVisualStyles();
        using (var form = new Form())
        using (var view = new WebView2())
        using (var timer = new System.Windows.Forms.Timer()) {
            form.Text = "Desktop synthetic WebView2 test";
            form.ShowInTaskbar = false;
            form.StartPosition = FormStartPosition.Manual;
            form.Location = new Point(-30000, -30000);
            form.Size = new Size(1280, 900);
            view.Dock = DockStyle.Fill;
            form.Controls.Add(view);
            timer.Interval = 200;
            timer.Tick += (s, e) => { if (File.Exists(stopFile)) form.Close(); };
            form.Shown += async (s, e) => {
                try {
                    var options = new CoreWebView2EnvironmentOptions("--remote-debugging-port=" + port);
                    var env = await CoreWebView2Environment.CreateAsync(null, profile, options);
                    await view.EnsureCoreWebView2Async(env);
                    if (!string.IsNullOrWhiteSpace(url) && url != "about:blank") {
                        view.CoreWebView2.Navigate(url);
                    }
                    timer.Start();
                } catch (Exception error) {
                    Console.Error.WriteLine(error);
                    form.Close();
                }
            };
            Application.Run(form);
        }
    }
}
'@
[DesktopWebViewHost]::Run($Profile, $Port, $StopFile, $Url)
