using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

namespace VibeVpnUi;

// Main window of the Windows client. Deliberately thin: all tunnel
// work stays in vibe-vpn.exe (service install/start, the client daemon
// itself); this window only picks a config, asks for connect/disconnect
// through the same verbs the CLI exposes, and polls the daemon's ctl
// unix socket for status — the same channel `vibe-vpn status` reads.
public partial class MainWindow : Window
{
    private readonly string _vibeExe;
    private readonly DispatcherTimer _timer;
    private string _ctlPath = "";
    private bool _refreshing;

    public MainWindow()
    {
        InitializeComponent();

        var dir = AppContext.BaseDirectory;
        var beside = Path.Combine(dir, "vibe-vpn.exe");
        _vibeExe = File.Exists(beside) ? beside : "vibe-vpn.exe";

        ConfigPathBox.Text = DefaultConfigPath(dir);
        LoadConfigLabels();

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();
        Loaded += async (_, _) => await RefreshAsync();
    }

    private static string DefaultConfigPath(string dir)
    {
        foreach (var candidate in new[]
        {
            Path.Combine(dir, "client", "client.yaml"),
            Path.Combine(dir, "client.yaml"),
            Path.Combine(dir, "..", "client", "client.yaml"),
        })
        {
            if (File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }
        return Path.Combine(dir, "client.yaml");
    }

    private void Log(string msg)
    {
        LogBox.AppendText(msg + Environment.NewLine);
        LogBox.ScrollToEnd();
    }

    private void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "vibe-vpn client config (*.yaml)|*.yaml;*.yml|All files (*.*)|*.*",
            Title = "Select client.yaml",
        };
        if (dlg.ShowDialog() == true)
        {
            ConfigPathBox.Text = dlg.FileName;
        }
    }

    private void ConfigPathBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        LoadConfigLabels();
    }

    // Minimal line scan for the three keys the window needs. The full
    // YAML is parsed by vibe-vpn itself; the UI only displays values.
    private void LoadConfigLabels()
    {
        _ctlPath = "";
        var server = "—";
        var ctl = "—";
        try
        {
            foreach (var raw in File.ReadLines(ConfigPathBox.Text))
            {
                var line = raw.Trim();
                if (line.StartsWith("server:", StringComparison.Ordinal))
                {
                    server = line.Substring("server:".Length).Trim().Trim('"', '\'');
                }
                else if (line.StartsWith("ctl:", StringComparison.Ordinal))
                {
                    ctl = line.Substring("ctl:".Length).Trim().Trim('"', '\'');
                    _ctlPath = ctl;
                }
            }
        }
        catch (Exception ex)
        {
            server = "(config unreadable: " + ex.Message + ")";
        }
        ServerLabel.Text = "server: " + server;
        CtlLabel.Text = "ctl: " + ctl;
    }

    private async Task<string> CtlRequestAsync(string request)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await sock.ConnectAsync(new UnixDomainSocketEndPoint(_ctlPath), cts.Token);
        await sock.SendAsync(Encoding.UTF8.GetBytes(request), cts.Token);
        var sb = new StringBuilder();
        var buf = new byte[4096];
        while (true)
        {
            int n = await sock.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            if (n == 0)
            {
                break;
            }
            sb.Append(Encoding.UTF8.GetString(buf, 0, n));
        }
        return sb.ToString();
    }

    private static Dictionary<string, string> ParseStatus(string text)
    {
        var map = new Dictionary<string, string>();
        foreach (var tok in text.Split(' ', '\n', '\r'))
        {
            int eq = tok.IndexOf('=');
            if (eq > 0)
            {
                map[tok.Substring(0, eq)] = tok.Substring(eq + 1);
            }
        }
        return map;
    }

    private async Task RefreshAsync()
    {
        if (_refreshing || string.IsNullOrEmpty(_ctlPath))
        {
            return;
        }
        _refreshing = true;
        try
        {
            ServiceText.Text = await ServiceStateAsync();
            string text;
            try
            {
                text = await CtlRequestAsync("status\n");
            }
            catch (Exception)
            {
                SetDisconnected();
                return;
            }
            var s = ParseStatus(text);
            StatusDot.Fill = Brushes.LimeGreen;
            StatusText.Text = "connected";
            string Field(string k) => s.TryGetValue(k, out var v) ? v : "—";
            StatsText.Text =
                $"tx {Field("tx_pkts")} pkts / {Field("tx_bytes")} B    " +
                $"rx {Field("rx_pkts")} pkts / {Field("rx_bytes")} B\n" +
                $"rtt {Field("rtt")}    handshakes {Field("handshakes")}    " +
                $"reconnects {Field("reconnects")}    rekeys {Field("rekeys")}    dropped {Field("dropped")}";
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void SetDisconnected()
    {
        StatusDot.Fill = Brushes.Gray;
        StatusText.Text = "disconnected";
        StatsText.Text = "";
    }

    private async Task<string> ServiceStateAsync()
    {
        try
        {
            var psi = new ProcessStartInfo("sc.exe", "query vibe-vpn")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi)!;
            string outText = await p.StandardOutput.ReadToEndAsync();
            await Task.Run(() => p.WaitForExit());
            if (p.ExitCode != 0)
            {
                return "service: not installed";
            }
            if (outText.Contains("RUNNING"))
            {
                return "service: RUNNING";
            }
            if (outText.Contains("STOPPED"))
            {
                return "service: STOPPED";
            }
            return "service: installed";
        }
        catch (Exception ex)
        {
            return "service: ? (" + ex.Message + ")";
        }
    }

    // Starts vibe-vpn elevated (UAC) and waits for it to finish. Used
    // for service install/uninstall, which need Administrator; the
    // Connect action deliberately goes through the service so no
    // elevated console stays open afterwards.
    private async Task<int?> RunElevatedAsync(string arguments, string what)
    {
        Log(what + " (UAC prompt expected)...");
        var psi = new ProcessStartInfo(_vibeExe, arguments)
        {
            Verb = "runas",
            UseShellExecute = true,
        };
        using var p = Process.Start(psi);
        if (p == null)
        {
            Log(what + ": failed to start (cancelled at UAC?)");
            return null;
        }
        await Task.Run(() => p.WaitForExit());
        Log($"{what}: exit code {p.ExitCode}");
        return p.ExitCode;
    }

    private async void ConnectButton_Click(object sender, RoutedEventArgs e)
    {
        var cfg = ConfigPathBox.Text.Trim();
        if (!File.Exists(cfg))
        {
            Log("config not found: " + cfg);
            return;
        }
        await RunElevatedAsync($"service install -config \"{cfg}\"", "install/start service");
        await RefreshAsync();
    }

    private async void DisconnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_ctlPath))
        {
            Log("no ctl socket in config; nothing to stop");
            return;
        }
        try
        {
            string reply = await CtlRequestAsync("stop\n");
            Log("stop sent: " + reply.Trim());
        }
        catch (Exception ex)
        {
            Log("stop failed (already disconnected?): " + ex.Message);
        }
        await RefreshAsync();
    }

    private async void RefreshButton_Click(object sender, RoutedEventArgs e)
    {
        await RefreshAsync();
    }

    private async void UninstallButton_Click(object sender, RoutedEventArgs e)
    {
        await RunElevatedAsync("service uninstall", "uninstall service");
        await RefreshAsync();
    }

    private void SshButton_Click(object sender, RoutedEventArgs e)
    {
        var target = SshTargetBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(target) || target.StartsWith("-", StringComparison.Ordinal) ||
            target.Any(char.IsWhiteSpace))
        {
            Log("invalid ssh target: " + target);
            return;
        }
        var cfg = ConfigPathBox.Text.Trim();
        var psi = new ProcessStartInfo(_vibeExe, $"ssh -config \"{cfg}\" -- {target}")
        {
            UseShellExecute = true,
        };
        try
        {
            Process.Start(psi);
            Log("ssh started in a new window: " + target);
        }
        catch (Exception ex)
        {
            Log("ssh start failed: " + ex.Message);
        }
    }
}
