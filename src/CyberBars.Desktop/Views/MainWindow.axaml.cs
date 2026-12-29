using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CyberBars.Core.Models;
using CyberBars.Core.Platform;
using CyberBars.Core.Services;

namespace CyberBars.Desktop.Views;

public partial class MainWindow : Window
{
    private const int MaxLogLines = 500;

    private readonly IPlatformService _platform;
    private readonly ConfigStore _configStore;
    private readonly SubscriptionService _subscriptionService = new();
    private readonly SingBoxRunner _runner;
    private readonly List<string> _logLines = new();
    private readonly ConcurrentQueue<string> _pendingLogs = new();
    private readonly DispatcherTimer _logFlushTimer;
    private readonly DispatcherTimer _appStateTimer;
    private readonly List<(AppEntry App, Button ActionButton)> _appActionButtons = new();
    private readonly SemaphoreSlim _connectLock = new(1, 1);

    private static readonly IBrush BrushRowBg = new SolidColorBrush(Color.Parse("#131922"));
    private static readonly IBrush BrushRowHover = new SolidColorBrush(Color.Parse("#18212D"));
    private static readonly IBrush BrushIconBg = new SolidColorBrush(Color.Parse("#0E1F1B"));
    private static readonly IBrush BrushIconBorder = new SolidColorBrush(Color.Parse("#1B4339"));

    private AppConfig _config;
    private CancellationTokenSource? _connectCts;
    private int _selectedAppIndex = -1;
    private bool _exiting;
    private bool _isDemoMode;
    private bool _confirmingClose;
    private bool _maskSubUrl = true;
    private bool _suppressServerSelection;
    private bool _suppressAutoStartEvent;
    private double _trafficRatio;
    private UpdateReleaseInfo? _availableUpdate;

    public MainWindow()
    {
        InitializeComponent();

        _platform = PlatformFactory.CreateDefault();
        _configStore = new ConfigStore(_platform.Paths);
        _runner = new SingBoxRunner(_platform);
        _config = _configStore.Load();

        TxtTitleBar.Text = "#  cyberbars";
        TxtTableHint.Text = $"+ Перетащите {_platform.AppExtensionHint} в любую область списка  ·  Клик по приложению — настройка и удаление";
        TxtEmptyHint.Text = $"Перетащите {_platform.AppExtensionHint} прямо сюда\nили нажмите «+ ДОБАВИТЬ».";
        TxtKillMechanism.Text = _platform.IsMacOs ? "✓ Kill Switch (POSIX)" : "✓ Kill Switch (Job Object)";
        BadgeFirewallBlock.IsVisible = true;
        TxtPaths.Text =
            $"Данные:   {_platform.Paths.DataDirectory}\n" +
            $"Конфиг:   {_configStore.ConfigPath}";

        // Show native-style traffic lights on macOS and Windows caption buttons on Windows.
        PanelMacButtons.IsVisible = _platform.IsMacOs;
        PanelWinButtons.IsVisible = !_platform.IsMacOs;
        TitleBarGrid.Margin = _platform.IsMacOs
            ? new Thickness(12, 0, 14, 0)
            : new Thickness(14, 0, 0, 0);

        var mod = _platform.ShortcutModifier;
        TxtShortcutsHint.Text = $"{mod}+1–4 · {mod}+R";
        ToolTip.SetTip(TabApps, $"Приложения ({mod}+1)");
        ToolTip.SetTip(TabLogs, $"Логи ({mod}+2)");
        ToolTip.SetTip(TabSecurity, $"Защита ({mod}+3)");
        ToolTip.SetTip(TabSettings, $"Настройки ({mod}+4)");
        ToolTip.SetTip(BtnRefresh, $"Обновить список серверов ({mod}+R)");

        TrafficBarTrack.SizeChanged += (_, _) => UpdateTrafficBarWidth();
        KeyDown += OnMainWindowKeyDown;

        AddHandler(DragDrop.DragOverEvent, OnDragOver);
        AddHandler(DragDrop.DragLeaveEvent, OnDragLeave);
        AddHandler(DragDrop.DropEvent, OnDrop);

        _logFlushTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(180) };
        _logFlushTimer.Tick += (_, _) => FlushPendingLogs();
        _logFlushTimer.Start();

        _appStateTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
        _appStateTimer.Tick += async (_, _) => await RefreshAppRunningStatesAsync();
        _appStateTimer.Start();

        _runner.LogReceived += EnqueueLog;
        _runner.StateChanged += state => Dispatcher.UIThread.Post(() => UpdateStatusUi(state));
        _runner.UnexpectedExit += msg => Dispatcher.UIThread.Post(async () =>
            await ShowMessageAsync("CyberBars — Kill Switch", msg));

        Opened += async (_, _) =>
        {
            ApplyWindowsRoundedCorners(this);
            if (_isDemoMode) return;
            await _runner.DetectVersionAsync();
            UpdateVersionLabel();
            _ = CheckForUpdatesAsync();
        };

        PropertyChanged += (_, e) =>
        {
            if (e.Property == WindowStateProperty)
            {
                var active = WindowState != WindowState.Minimized && IsVisible;
                LogoControl.SetAnimationActive(active);
                SubCipherMask.SetAnimationActive(active);
                if (active) _appStateTimer.Start();
                else _appStateTimer.Stop();
                if (WindowState == WindowState.Minimized && _config.MinimizeToTray && !_exiting)
                {
                    Hide();
                }
            }
        };

        Closing += async (_, e) =>
        {
            if (_exiting || _isDemoMode) return;
            if (_config.MinimizeToTray)
            {
                e.Cancel = true;
                Hide();
                LogoControl.SetAnimationActive(false);
                return;
            }

            if (HasActiveVpnOrApps() && !_confirmingClose)
            {
                e.Cancel = true;
                _confirmingClose = true;
                var ok = await ShowConfirmAsync(
                    "Закрыть CyberBars?",
                    "Сейчас активен VPN или запущены защищённые приложения. При выходе Kill Switch завершит их.",
                    "ВЫЙТИ",
                    isDestructive: true);
                _confirmingClose = false;
                if (ok)
                {
                    _exiting = true;
                    ShutdownCore();
                    Close();
                    if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
                        desktop.Shutdown();
                }
                return;
            }

            _exiting = true;
            ShutdownCore();
            if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktopExit)
                desktopExit.Shutdown();
        };

        ApplyConfigToUi();
    }

    public void RestoreFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        LogoControl.SetAnimationActive(true);
        SubCipherMask.SetAnimationActive(true);
        _appStateTimer.Start();
        _ = RefreshAppRunningStatesAsync();
        Activate();
    }

    public void ForceExit()
    {
        _exiting = true;
        ShutdownCore();
        Close();
    }

    public async Task<bool> ForceExitWithConfirmAsync()
    {
        if (HasActiveVpnOrApps())
        {
            RestoreFromTray();
            var ok = await ShowConfirmAsync(
                "Выйти из CyberBars?",
                "Сейчас активен VPN или запущены защищённые приложения. При выходе Kill Switch завершит их.",
                "ВЫЙТИ",
                isDestructive: true);
            if (!ok) return false;
        }

        ForceExit();
        return true;
    }

    private bool HasActiveVpnOrApps()
        => _runner.State is VpnState.Connected or VpnState.Connecting
           || _runner.GetActiveLaunchedApps().Count > 0;

    private void OnMainWindowKeyDown(object? sender, KeyEventArgs e)
    {
        var hasPrimaryMod = _platform.IsMacOs
            ? e.KeyModifiers.HasFlag(KeyModifiers.Meta)
            : e.KeyModifiers.HasFlag(KeyModifiers.Control);

        if (!hasPrimaryMod) return;

        switch (e.Key)
        {
            case Key.D1: e.Handled = true; SwitchTab(0); break;
            case Key.D2: e.Handled = true; SwitchTab(1); break;
            case Key.D3: e.Handled = true; SwitchTab(2); break;
            case Key.D4: e.Handled = true; SwitchTab(3); break;
            case Key.R:
                if (BtnRefresh.IsEnabled)
                {
                    e.Handled = true;
                    OnRefreshSubscriptionClick(BtnRefresh, new RoutedEventArgs());
                }
                break;
        }
    }

    private void ShutdownCore()
    {
        _logFlushTimer.Stop();
        _appStateTimer.Stop();
        _connectCts?.Cancel();
        LogoControl.SetAnimationActive(false);
        SubCipherMask.SetAnimationActive(false);
        if (!_isDemoMode)
        {
            _config.SubscriptionUrl = TxtSubUrl.Text?.Trim() ?? string.Empty;
            SaveConfig();
        }
        _runner.Dispose();
    }

    private void ApplyConfigToUi()
    {
        TxtSubUrl.Text = _config.SubscriptionUrl;
        UpdateSubUrlMaskState();
        _suppressAutoStartEvent = true;
        try { ChkAutoStart.IsChecked = !_isDemoMode && _platform.Shell.IsAutoStartEnabled(); }
        finally { _suppressAutoStartEvent = false; }
        ChkMinToTray.IsChecked = _config.MinimizeToTray;
        ChkAutoPing.IsChecked = _config.AutoPingOnConnect;
        ChkKillOnDisconnect.IsChecked = _config.KillAppsOnDisconnect;

        UpdateTrafficUi(SubscriptionUserInfo.Parse(_config.SubscriptionUserInfoRaw), _config.CachedNodes.Count);
        PopulateServers(_config.CachedNodes, _config.SelectedServerTag);
        RefreshAppsList();
        RefreshActiveProcesses();
        UpdateStatusUi(_runner.State);
    }

    private void UpdateTrafficUi(SubscriptionUserInfo? info, int serverCount)
    {
        TxtBadgeServers.Text = $"[СЕРВЕРОВ: {serverCount}]";
        if (info == null)
        {
            TxtTrafficStats.Text = serverCount > 0 ? $"Загружено серверов: {serverCount}" : "Подписка не загружена";
            TxtBadgeExpire.Text = "[ДО: —]";
            TxtBadgeSubStatus.Text = serverCount > 0 ? "[АКТИВНА]" : "[НЕТ ДАННЫХ]";
            TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource(serverCount > 0 ? "BrushEmeraldDark" : "BrushTextMuted")!;
            TrafficBarFill.Width = 0;
            return;
        }

        TxtTrafficStats.Text = info.FormatSummary();
        TxtBadgeExpire.Text = info.ExpireUnix > 0
            ? $"[ДО: {DateTimeOffset.FromUnixTimeSeconds(info.ExpireUnix).ToLocalTime():dd.MM.yyyy}]"
            : "[БЕЗЛИМИТ]";
        TxtBadgeSubStatus.Text = "[АКТИВНА]";
        TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushEmeraldDark")!;

        if (info.Total > 0)
        {
            _trafficRatio = Math.Clamp((double)(info.Upload + info.Download) / info.Total, 0.0, 1.0);
        }
        else
        {
            _trafficRatio = 0;
        }
        UpdateTrafficBarWidth();
    }

    private void UpdateTrafficBarWidth()
    {
        var trackW = TrafficBarTrack.Bounds.Width;
        if (trackW <= 4) trackW = Math.Max(200, Bounds.Width - 68);
        TrafficBarFill.Width = _trafficRatio > 0 ? Math.Max(6, _trafficRatio * trackW) : 0;
    }

    private void UpdateVersionLabel()
    {
        if (_runner.DetectedVersion != null)
        {
            var xraySuffix = !string.IsNullOrEmpty(_runner.LocateXray()) ? " · xray" : string.Empty;
            TxtVersion.Text = $"sing-box {_runner.DetectedVersion}{xraySuffix}";
            TxtVersion.Foreground = (IBrush)this.FindResource("BrushTextMuted")!;
        }
        else if (!string.IsNullOrEmpty(_runner.SingBoxExePath))
        {
            TxtVersion.Text = "sing-box найден";
            TxtVersion.Foreground = (IBrush)this.FindResource("BrushWarning")!;
        }
        else
        {
            TxtVersion.Text = $"{_platform.Paths.SingBoxBinaryName} не найден";
            TxtVersion.Foreground = (IBrush)this.FindResource("BrushDanger")!;
        }
    }

    private void PopulateServers(List<ProxyNode> nodes, string? preferredTag)
    {
        _suppressServerSelection = true;
        try
        {
            CmbServers.ItemsSource = null;
            CmbServers.ItemsSource = nodes;
            if (nodes.Count == 0) return;

            var idx = !string.IsNullOrWhiteSpace(preferredTag)
                ? nodes.FindIndex(n => n.Tag.Equals(preferredTag, StringComparison.OrdinalIgnoreCase))
                : -1;
            CmbServers.SelectedIndex = idx >= 0 ? idx : 0;
        }
        finally
        {
            _suppressServerSelection = false;
        }
    }

    private void RefreshAppsList()
    {
        AppsRowsContainer.Children.Clear();
        _appActionButtons.Clear();
        var hasApps = _config.Apps.Count > 0;
        AppsListPanel.IsVisible = hasApps;
        EmptyStatePanel.IsVisible = !hasApps;
        TxtAppsCount.Text = _config.Apps.Count.ToString();

        var border = (IBrush)this.FindResource("BrushBorder")!;
        var borderHover = (IBrush)this.FindResource("BrushBorderHover")!;
        var emerald = (IBrush)this.FindResource("BrushEmerald")!;
        var textPrimary = (IBrush)this.FindResource("BrushTextPrimary")!;
        var textSecondary = (IBrush)this.FindResource("BrushTextSecondary")!;
        var mono = (FontFamily)this.FindResource("FontMono")!;

        var serverChoices = new List<AddAppWindow.ServerChoiceItem>
        {
            new() { Tag = string.Empty, Label = "По умолчанию" }
        };
        foreach (var n in _config.CachedNodes)
            serverChoices.Add(new AddAppWindow.ServerChoiceItem { Tag = n.Tag, Label = n.ToString() });

        for (var i = 0; i < _config.Apps.Count; i++)
        {
            var idx = i;
            var app = _config.Apps[i];
            var modeText = app.MatchMode switch
            {
                AppMatchMode.Folder => "Вся папка",
                AppMatchMode.Path => "По пути",
                AppMatchMode.Name => "По имени",
                _ => "Вся папка"
            };

            var rowBorder = new Border
            {
                Background = BrushRowBg,
                BorderBrush = border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(12, 10),
                Cursor = new Cursor(StandardCursorType.Hand),
                Focusable = true
            };

            rowBorder.PointerEntered += (_, _) =>
            {
                rowBorder.Background = BrushRowHover;
                rowBorder.BorderBrush = borderHover;
            };
            rowBorder.PointerExited += (_, _) =>
            {
                rowBorder.Background = BrushRowBg;
                rowBorder.BorderBrush = border;
            };
            rowBorder.KeyDown += async (_, e) =>
            {
                if (e.Key == Key.Enter && ReferenceEquals(e.Source, rowBorder))
                {
                    e.Handled = true;
                    await EditAppAtIndexAsync(idx);
                }
            };

            var grid = new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("38,140,*,186,118")
            };

            var iconBox = new Border
            {
                Width = 28,
                Height = 28,
                CornerRadius = new CornerRadius(6),
                Background = BrushIconBg,
                BorderBrush = BrushIconBorder,
                BorderThickness = new Thickness(1),
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = ">_",
                    FontFamily = mono,
                    FontSize = 10,
                    FontWeight = FontWeight.Bold,
                    Foreground = emerald,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            };

            var txtName = new TextBlock
            {
                Text = app.Name,
                Foreground = textPrimary,
                FontSize = 13,
                FontWeight = FontWeight.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(txtName, 1);

            var txtPath = new TextBlock
            {
                Text = app.ExePath,
                FontFamily = mono,
                FontSize = 11,
                Foreground = textSecondary,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 14, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            ToolTip.SetTip(txtPath, $"{app.ExePath}\nРежим фильтра: {modeText} (клик по строке — настройки и удаление)");
            Grid.SetColumn(txtPath, 2);

            var serverCombo = new ComboBox
            {
                ItemsSource = serverChoices,
                Height = 28,
                Width = 176,
                FontSize = 11.5,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center
            };
            serverCombo.Classes.Add("cyber");
            var selSrvIdx = !string.IsNullOrWhiteSpace(app.ServerTag)
                ? serverChoices.FindIndex(c => c.Tag.Equals(app.ServerTag, StringComparison.OrdinalIgnoreCase))
                : 0;
            serverCombo.SelectedIndex = selSrvIdx >= 0 ? selSrvIdx : 0;
            var initialLabel = serverChoices[serverCombo.SelectedIndex].Label;
            ToolTip.SetTip(serverCombo, $"Сервер: {initialLabel}\nМожно запускать разные приложения через разные серверы одновременно");
            serverCombo.SelectionChanged += async (_, _) =>
            {
                if (serverCombo.SelectedItem is not AddAppWindow.ServerChoiceItem choice) return;
                ToolTip.SetTip(serverCombo, $"Сервер: {choice.Label}\nМожно запускать разные приложения через разные серверы одновременно");
                if (string.Equals(app.ServerTag, choice.Tag, StringComparison.OrdinalIgnoreCase)) return;

                app.ServerTag = choice.Tag;
                SaveConfig();
                var label = string.IsNullOrWhiteSpace(choice.Tag) ? "По умолчанию" : choice.Label;
                AppendLog($"[cyberbars] Сервер для «{app.Name}» → {label}");
                if (_runner.State is VpnState.Connected or VpnState.Connecting)
                    await EnsureConnectedAsync();
            };
            Grid.SetColumn(serverCombo, 3);

            var isRunning = !_isDemoMode && _runner.IsAppRunning(app);
            var btnLaunch = new Button
            {
                Height = 28,
                MinWidth = 112,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left
            };
            btnLaunch.Classes.Add("cyber");
            ApplyAppActionButtonStyle(btnLaunch, isRunning);
            btnLaunch.Click += async (_, e) =>
            {
                e.Handled = true;
                if (Equals(btnLaunch.Tag, true))
                    await CloseAppAtIndexAsync(idx);
                else
                    await LaunchAppAtIndexAsync(idx);
            };
            Grid.SetColumn(btnLaunch, 4);
            _appActionButtons.Add((app, btnLaunch));

            grid.Children.AddRange([iconBox, txtName, txtPath, serverCombo, btnLaunch]);
            rowBorder.Child = grid;
            rowBorder.PointerPressed += async (_, e) =>
            {
                if (!e.GetCurrentPoint(rowBorder).Properties.IsLeftButtonPressed) return;
                if (e.Source is Visual v && (v is ComboBox || v is Button || v.FindAncestorOfType<ComboBox>() != null || v.FindAncestorOfType<Button>() != null))
                    return;
                await EditAppAtIndexAsync(idx);
            };
            AppsRowsContainer.Children.Add(rowBorder);
        }
    }

    private void RefreshActiveProcesses()
    {
        if (_isDemoMode) return;
        ActiveProcsPanel.Children.Clear();
        var active = _runner.GetActiveLaunchedApps();
        var mono = (FontFamily)this.FindResource("FontMono")!;
        var fg = (IBrush)this.FindResource("BrushTextPrimary")!;
        var muted = (IBrush)this.FindResource("BrushTextMuted")!;

        if (active.Count == 0)
        {
            ActiveProcsPanel.Children.Add(new TextBlock
            {
                Text = "Нет активных процессов, запущенных через CyberBars.",
                FontFamily = mono,
                FontSize = 11,
                Foreground = muted
            });
            return;
        }

        foreach (var (pid, name) in active)
        {
            ActiveProcsPanel.Children.Add(new TextBlock
            {
                Text = $"[PID {pid}]  {name}",
                FontFamily = mono,
                FontSize = 11,
                Foreground = fg
            });
        }
    }

    private void EnqueueLog(string line)
    {
        _pendingLogs.Enqueue(line);
    }

    private void AppendLog(string line)
    {
        _pendingLogs.Enqueue(line);
        FlushPendingLogs();
    }

    private void FlushPendingLogs()
    {
        if (_pendingLogs.IsEmpty) return;

        var added = false;
        while (_pendingLogs.TryDequeue(out var line))
        {
            if (_logLines.Count >= MaxLogLines) _logLines.RemoveAt(0);
            _logLines.Add(line);
            added = true;
        }

        if (!added) return;
        TxtLogs.Text = string.Join(Environment.NewLine, _logLines);
        if (PageLogs.IsVisible)
            LogScrollViewer.ScrollToEnd();
    }

    private void UpdateStatusUi(VpnState state)
    {
        var emerald = (IBrush)this.FindResource("BrushEmerald")!;
        var danger = (IBrush)this.FindResource("BrushDanger")!;
        var warning = (IBrush)this.FindResource("BrushWarning")!;

        switch (state)
        {
            case VpnState.Connected:
                StatusDot.Fill = emerald;
                TxtStatus.Text = "ПОДКЛЮЧЕНО";
                TxtStatus.Foreground = emerald;
                BtnConnect.Content = "ОТКЛЮЧИТЬ";
                BtnConnect.Classes.Remove("primary");
                if (!BtnConnect.Classes.Contains("danger")) BtnConnect.Classes.Add("danger");
                if (_config.AutoPingOnConnect && !_isDemoMode) _ = RunPingTestAsync();
                break;
            case VpnState.Connecting:
                StatusDot.Fill = warning;
                TxtStatus.Text = "ПОДКЛЮЧЕНИЕ...";
                TxtStatus.Foreground = warning;
                BtnConnect.Content = "ОТМЕНА";
                BtnConnect.Classes.Remove("primary");
                BtnConnect.Classes.Remove("danger");
                break;
            case VpnState.Error:
                StatusDot.Fill = danger;
                TxtStatus.Text = "ОШИБКА";
                TxtStatus.Foreground = danger;
                BtnConnect.Content = "ПОДКЛЮЧИТЬ";
                BtnConnect.Classes.Remove("danger");
                if (!BtnConnect.Classes.Contains("primary")) BtnConnect.Classes.Add("primary");
                break;
            default:
                StatusDot.Fill = danger;
                TxtStatus.Text = "ОТКЛЮЧЕНО";
                TxtStatus.Foreground = danger;
                BtnConnect.Content = "ПОДКЛЮЧИТЬ";
                BtnConnect.Classes.Remove("danger");
                if (!BtnConnect.Classes.Contains("primary")) BtnConnect.Classes.Add("primary");
                BtnPing.Content = "⚡ ПИНГ";
                break;
        }
    }

    // --- Event Handlers ---
    private void OnTitleBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        if (e.Source is Visual v && (v is Button || v.FindAncestorOfType<Button>() != null))
            return;
        if (e.ClickCount == 2)
        {
            ToggleMaximize();
            return;
        }
        BeginMoveDrag(e);
    }

    private void OnMinimizeClick(object? sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void OnMaximizeClick(object? sender, RoutedEventArgs e) => ToggleMaximize();

    private void ToggleMaximize()
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        var isMax = WindowState == WindowState.Maximized;
        WindowOuterBorder.CornerRadius = isMax ? new CornerRadius(0) : new CornerRadius(8);
        WindowFrameOverlay.CornerRadius = isMax ? new CornerRadius(0) : new CornerRadius(8);
        TitleBarBorder.CornerRadius = isMax ? new CornerRadius(0) : new CornerRadius(8, 8, 0, 0);
        FooterBorder.CornerRadius = isMax ? new CornerRadius(0) : new CornerRadius(0, 0, 8, 8);
        IconMaximize.Data = Geometry.Parse(isMax
            ? "M 2.5,0.6 L 9.4,0.6 L 9.4,7.5 M 0.6,2.5 L 7.5,2.5 L 7.5,9.4 L 0.6,9.4 Z"
            : "M 0.6,0.6 L 9.4,0.6 L 9.4,9.4 L 0.6,9.4 Z");
    }

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    internal static void ApplyWindowsRoundedCorners(Window window)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var handle = window.TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
            if (handle == IntPtr.Zero) return;
            // DWMWA_WINDOW_CORNER_PREFERENCE (33) = DWMWCP_ROUND (2)
            int preference = 2;
            DwmSetWindowAttribute(handle, 33, ref preference, sizeof(int));
        }
        catch { }
    }
    private void OnCloseClick(object? sender, RoutedEventArgs e) => Close();

    private void OnTabAppsClick(object? sender, RoutedEventArgs e) => SwitchTab(0);
    private void OnTabLogsClick(object? sender, RoutedEventArgs e) => SwitchTab(1);
    private void OnTabSecurityClick(object? sender, RoutedEventArgs e) => SwitchTab(2);
    private void OnTabSettingsClick(object? sender, RoutedEventArgs e) => SwitchTab(3);

    public void SwitchTab(int index)
    {
        PageApps.IsVisible = index == 0;
        PageLogs.IsVisible = index == 1;
        PageSecurity.IsVisible = index == 2;
        PageSettings.IsVisible = index == 3;
        BtnAddApp.IsVisible = index == 0;

        SetTabActive(TabApps, index == 0);
        SetTabActive(TabLogs, index == 1);
        SetTabActive(TabSecurity, index == 2);
        SetTabActive(TabSettings, index == 3);

        if (index == 2) RefreshActiveProcesses();
    }

    private void UpdateSubUrlMaskState()
    {
        var hasText = !string.IsNullOrWhiteSpace(TxtSubUrl.Text);
        var showCipher = _maskSubUrl && hasText && !TxtSubUrl.IsFocused;
        SubCipherContainer.IsVisible = showCipher;
        BtnToggleSubMask.Content = _maskSubUrl ? "◈" : "⊘";
        BtnToggleSubMask.Foreground = (IBrush)this.FindResource(_maskSubUrl ? "BrushEmerald" : "BrushTextMuted")!;
    }

    private void OnToggleSubMaskClick(object? sender, RoutedEventArgs e)
    {
        _maskSubUrl = !_maskSubUrl;
        UpdateSubUrlMaskState();
        if (!_maskSubUrl)
            TxtSubUrl.Focus();
    }

    private void OnSubCipherClicked(object? sender, PointerPressedEventArgs e)
    {
        SubCipherContainer.IsVisible = false;
        TxtSubUrl.Focus();
        TxtSubUrl.SelectAll();
    }

    private void OnSubUrlGotFocus(object? sender, GotFocusEventArgs e)
    {
        SubCipherContainer.IsVisible = false;
    }

    private void OnSubUrlLostFocus(object? sender, RoutedEventArgs e)
    {
        UpdateSubUrlMaskState();
    }

    private static void SetTabActive(Button btn, bool active)
    {
        if (active)
        {
            if (!btn.Classes.Contains("active")) btn.Classes.Add("active");
        }
        else
        {
            btn.Classes.Remove("active");
        }
    }

    private async void OnRefreshSubscriptionClick(object? sender, RoutedEventArgs e)
    {
        var url = TxtSubUrl.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(url))
        {
            await ShowMessageAsync("CyberBars", "Введите URL подписки.");
            return;
        }

        BtnRefresh.IsEnabled = false;
        TxtTrafficStats.Text = "Загрузка подписки...";
        TxtBadgeSubStatus.Text = "[ЗАГРУЗКА]";
        TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushWarning")!;
        try
        {
            var result = await _subscriptionService.FetchAsync(url);
            if (result.Nodes.Count == 0)
            {
                TxtTrafficStats.Text = "Поддерживаемые серверы не найдены в подписке.";
                TxtBadgeSubStatus.Text = "[ПУСТО]";
                TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushDanger")!;
                return;
            }

            _config.SubscriptionUrl = url;
            _config.CachedNodes = result.Nodes;
            _config.SubscriptionUserInfoRaw = result.RawUserInfo ?? string.Empty;
            _config.LastUpdatedUtc = DateTime.UtcNow;
            SaveConfig();

            foreach (var app in _config.Apps)
            {
                if (!string.IsNullOrWhiteSpace(app.ServerTag) &&
                    !result.Nodes.Any(n => n.Tag.Equals(app.ServerTag, StringComparison.OrdinalIgnoreCase)))
                {
                    AppendLog($"[cyberbars] Внимание: сервер «{app.ServerTag}» для «{app.Name}» отсутствует в подписке — используется главный сервер.");
                }
            }

            PopulateServers(result.Nodes, _config.SelectedServerTag);
            RefreshAppsList();
            UpdateTrafficUi(result.UserInfo, result.Nodes.Count);
            AppendLog($"[cyberbars] Подписка обновлена: {result.Nodes.Count} серверов.");
        }
        catch (Exception ex)
        {
            var friendly = FormatFriendlySubscriptionError(ex);
            TxtTrafficStats.Text = "Ошибка обновления подписки";
            TxtBadgeSubStatus.Text = "[ОШИБКА]";
            TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushDanger")!;
            AppendLog($"[cyberbars] Ошибка подписки: {ex.Message}");
            await ShowMessageAsync("Ошибка подписки", friendly);
        }
        finally
        {
            BtnRefresh.IsEnabled = true;
        }
    }

    private async void OnServerSelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (CmbServers.SelectedItem is not ProxyNode node) return;

        _config.SelectedServerTag = node.Tag;
        SaveConfig();

        if (_suppressServerSelection || _isDemoMode) return;

        if (_runner.State is VpnState.Connected or VpnState.Connecting)
        {
            var expectedHash = SingBoxRunner.ComputeConfigHash(node, _config.Apps, _runner.SchemaVersion, _config.CachedNodes);
            if (_runner.ActiveConfigHash != expectedHash)
            {
                AppendLog($"[cyberbars] Переключение сервера → {node.Tag}...");
                await EnsureConnectedAsync();
            }
        }
    }

    private async void OnPingClick(object? sender, RoutedEventArgs e) => await RunPingTestAsync();

    private async Task RunPingTestAsync()
    {
        if (!BtnPing.IsEnabled) return;
        if (CmbServers.SelectedItem is not ProxyNode node)
        {
            BtnPing.Content = "⚡ НЕТ";
            return;
        }

        BtnPing.IsEnabled = false;
        BtnPing.Content = "⚡ ...";
        try
        {
            var result = _runner.State == VpnState.Connected
                ? await PingService.TestConnectedTunnelPingAsync(SingBoxConfigGenerator.PingMixedPort)
                : await PingService.TestDirectPingAsync(node);

            BtnPing.Content = result.Success ? $"⚡ {result.Ms} мс" : "⚡ FAIL";
            BtnPing.Foreground = (IBrush)this.FindResource(
                !result.Success ? "BrushDanger" : (result.Ms < 120 ? "BrushEmerald" : (result.Ms <= 300 ? "BrushWarning" : "BrushDanger")))!;
        }
        catch
        {
            BtnPing.Content = "⚡ ERR";
            BtnPing.Foreground = (IBrush)this.FindResource("BrushDanger")!;
        }
        finally
        {
            BtnPing.IsEnabled = true;
        }
    }

    private static string FormatFriendlySubscriptionError(Exception ex)
    {
        if (ex is TimeoutException or TaskCanceledException)
            return "Превышено время ожидания ответа от сервера подписки.\nПроверьте подключение к интернету или попробуйте позже.";
        if (ex is System.Net.Http.HttpRequestException hre)
            return hre.StatusCode.HasValue
                ? $"Сервер подписки вернул ошибку HTTP {(int)hre.StatusCode}.\nПроверьте актуальность ссылки."
                : "Не удалось подключиться к серверу подписки.\nПроверьте интернет-соединение и корректность ссылки.";
        return $"Не удалось обновить подписку:\n{ex.Message}";
    }

    private async void OnConnectClick(object? sender, RoutedEventArgs e)
    {
        if (_runner.State is VpnState.Connecting or VpnState.Connected)
        {
            BtnConnect.IsEnabled = false;
            try
            {
                _connectCts?.Cancel();
                await Task.Run(() => _runner.Stop(_config.KillAppsOnDisconnect));
            }
            finally
            {
                BtnConnect.IsEnabled = true;
            }
            return;
        }
        await EnsureConnectedAsync();
    }

    private async Task<bool> EnsureConnectedAsync()
    {
        if (CmbServers.SelectedItem is not ProxyNode node)
        {
            await ShowMessageAsync("CyberBars", "Сначала добавьте подписку и выберите сервер.");
            return false;
        }

        var expectedHash = SingBoxRunner.ComputeConfigHash(node, _config.Apps, _runner.SchemaVersion, _config.CachedNodes);
        if (_runner.State == VpnState.Connected && _runner.ActiveConfigHash == expectedHash)
            return true;

        _connectCts?.Cancel();
        await _connectLock.WaitAsync();
        try
        {
            // Re-read current selected node after acquiring lock (user might have switched again while waiting).
            if (CmbServers.SelectedItem is not ProxyNode currentNode)
                return false;

            expectedHash = SingBoxRunner.ComputeConfigHash(currentNode, _config.Apps, _runner.SchemaVersion, _config.CachedNodes);
            if (_runner.State == VpnState.Connected && _runner.ActiveConfigHash == expectedHash)
                return true;

            _connectCts?.Dispose();
            _connectCts = new CancellationTokenSource();
            var ct = _connectCts.Token;

            var ok = await _runner.StartAsync(currentNode, _config.Apps, _config.CachedNodes, ct);
            if (!ok && !ct.IsCancellationRequested)
                await ShowMessageAsync("CyberBars", "Не удалось запустить ядро VPN. Проверьте вкладку «Логи».");
            return ok;
        }
        finally
        {
            _connectCts?.Dispose();
            _connectCts = null;
            _connectLock.Release();
        }
    }

    private async Task LaunchAppAtIndexAsync(int index)
    {
        if (index < 0 || index >= _config.Apps.Count) return;
        var app = _config.Apps[index];
        if (!await EnsureConnectedAsync()) return;

        try
        {
            _runner.LaunchAppThroughVpn(app);
            RefreshActiveProcesses();
            await RefreshAppRunningStatesAsync();
        }
        catch (Exception ex)
        {
            await ShowMessageAsync("CyberBars", $"Не удалось запустить приложение:\n{ex.Message}");
        }
    }

    private async Task CloseAppAtIndexAsync(int index)
    {
        if (index < 0 || index >= _config.Apps.Count) return;
        var app = _config.Apps[index];
        await Task.Run(() => _runner.CloseApp(app));
        RefreshActiveProcesses();
        await RefreshAppRunningStatesAsync();
    }

    private static void ApplyAppActionButtonStyle(Button btn, bool isRunning)
    {
        btn.Tag = isRunning;
        if (isRunning)
        {
            btn.Content = "■ ЗАКРЫТЬ";
            btn.Classes.Remove("outline");
            if (!btn.Classes.Contains("danger")) btn.Classes.Add("danger");
        }
        else
        {
            btn.Content = "▶ ЗАПУСТИТЬ";
            btn.Classes.Remove("danger");
            if (!btn.Classes.Contains("outline")) btn.Classes.Add("outline");
        }
    }

    private async Task RefreshAppRunningStatesAsync()
    {
        if (_isDemoMode || !IsVisible || !PageApps.IsVisible || _appActionButtons.Count == 0)
            return;

        var snapshot = _appActionButtons.ToList();
        var states = await Task.Run(() => snapshot.Select(item => _runner.IsAppRunning(item.App)).ToArray());

        for (var i = 0; i < snapshot.Count && i < states.Length; i++)
        {
            var btn = snapshot[i].ActionButton;
            var running = states[i];
            if (!Equals(btn.Tag, running))
                ApplyAppActionButtonStyle(btn, running);
        }
    }

    private async void OnAddAppClick(object? sender, RoutedEventArgs e)
    {
        List<string> paths;
        if (_platform.IsMacOs)
        {
            paths = await PickMacOsAppsNativeAsync();
        }
        else
        {
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Выберите приложение",
                AllowMultiple = true,
                FileTypeFilter = [new FilePickerFileType("Приложения и ярлыки") { Patterns = ["*.exe", "*.lnk"] }]
            });

            paths = files
                .Select(ExtractStoragePath)
                .Where(p => !string.IsNullOrEmpty(p))
                .Cast<string>()
                .ToList();
        }

        if (paths.Count > 0)
            await AddPathsAsync(paths);
    }

    private static string? ExtractStoragePath(IStorageItem item)
    {
        var p = item.TryGetLocalPath();
        if (string.IsNullOrWhiteSpace(p) && item.Path != null)
            p = item.Path.IsAbsoluteUri ? Uri.UnescapeDataString(item.Path.LocalPath) : item.Path.OriginalString;
        return string.IsNullOrWhiteSpace(p) ? null : p.TrimEnd('/', '\\');
    }

    private static async Task<List<string>> PickMacOsAppsNativeAsync()
    {
        var result = new List<string>();
        try
        {
            const string script =
                "set picked to choose file of type {\"com.apple.application-bundle\", \"public.unix-executable\"} " +
                "default location (POSIX file \"/Applications\") " +
                "with prompt \"Выберите приложение (.app)\" with multiple selections allowed\n" +
                "set outText to \"\"\n" +
                "repeat with f in picked\n" +
                "  set outText to outText & (POSIX path of f) & linefeed\n" +
                "end repeat\n" +
                "return outText";

            using var proc = new System.Diagnostics.Process
            {
                StartInfo = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "osascript",
                    ArgumentList = { "-e", script },
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                }
            };
            proc.Start();
            var stdout = await proc.StandardOutput.ReadToEndAsync();
            await proc.WaitForExitAsync();

            if (proc.ExitCode == 0 && !string.IsNullOrWhiteSpace(stdout))
            {
                foreach (var line in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var clean = line.TrimEnd('/');
                    if (!string.IsNullOrWhiteSpace(clean))
                        result.Add(clean);
                }
            }
        }
        catch { }

        return result;
    }

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        var ok = e.Data.Contains(DataFormats.Files);
        e.DragEffects = ok ? DragDropEffects.Copy : DragDropEffects.None;
        if (ok && PageApps.IsVisible)
            DragOverlay.IsVisible = true;
    }

    private void OnDragLeave(object? sender, DragEventArgs e)
    {
        DragOverlay.IsVisible = false;
    }

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        DragOverlay.IsVisible = false;
        var files = e.Data.GetFiles();
        var paths = files != null
            ? files.Select(ExtractStoragePath).Where(p => !string.IsNullOrEmpty(p)).Cast<string>().ToList()
            : new List<string>();

        if (paths.Count == 0 && e.Data.Contains(DataFormats.FileNames))
        {
            if (e.Data.Get(DataFormats.FileNames) is IEnumerable<string> rawNames)
                paths.AddRange(rawNames.Select(n => n.TrimEnd('/', '\\')).Where(n => !string.IsNullOrWhiteSpace(n)));
        }

        if (paths.Count > 0)
        {
            SwitchTab(0);
            await AddPathsAsync(paths);
        }
    }

    private async Task AddPathsAsync(List<string> paths)
    {
        var toAdd = new List<string>();
        var duplicates = new List<string>();

        foreach (var rawInput in paths)
        {
            var raw = rawInput.TrimEnd('/', '\\');
            var resolved = _platform.Shell.ResolveAppShortcut(raw) ?? raw;
            if (!_platform.Shell.IsSupportedAppPath(raw) && !File.Exists(resolved))
            {
                AppendLog($"[cyberbars] Пропущено: {raw}");
                continue;
            }

            var target = _platform.IsMacOs && raw.EndsWith(".app", StringComparison.OrdinalIgnoreCase) ? raw : resolved;
            var existingIdx = _config.Apps.FindIndex(a => a.ExePath.Equals(target, StringComparison.OrdinalIgnoreCase));
            if (existingIdx >= 0)
            {
                duplicates.Add(_config.Apps[existingIdx].Name);
                _selectedAppIndex = existingIdx;
                continue;
            }
            toAdd.Add(target);
        }

        for (var i = 0; i < toAdd.Count; i++)
        {
            var target = toAdd[i];
            var appName = Path.GetFileNameWithoutExtension(target);

            _config.Apps.Add(new AppEntry
            {
                Name = appName,
                ExePath = target,
                MatchMode = AppMatchMode.Folder,
                ServerTag = string.Empty
            });
            AppendLog($"[cyberbars] Добавлено: {appName} (режим: Вся папка)");
            SaveConfig();
        }

        if (duplicates.Count > 0 && toAdd.Count == 0)
            await ShowMessageAsync("CyberBars", $"Уже есть в списке: {string.Join(", ", duplicates)}.");

        RefreshAppsList();
        await SyncAppIsolationAsync();
    }

    private async Task SyncAppIsolationAsync()
    {
        if (_isDemoMode) return;
        var appsSnapshot = _config.Apps.ToList();
        await Task.Run(() => _runner.SyncOfflineFirewallBlock(appsSnapshot));
        if (_runner.State == VpnState.Connected)
            await EnsureConnectedAsync();
    }

    private async Task EditAppAtIndexAsync(int index)
    {
        if (index < 0 || index >= _config.Apps.Count) return;
        _selectedAppIndex = index;
        var app = _config.Apps[index];
        var dlg = new AddAppWindow(app, _config.CachedNodes, AppMatchMode.Folder);
        await ShowModalWithBackdropAsync(dlg);

        if (dlg.ResultAction == AppModalAction.Save)
        {
            app.Name = dlg.AppName;
            app.MatchMode = dlg.SelectedMode;
            app.ServerTag = dlg.SelectedServerTag;
            SaveConfig();
            RefreshAppsList();
            await SyncAppIsolationAsync();
        }
        else if (dlg.ResultAction == AppModalAction.Delete)
        {
            var confirmed = await ShowConfirmAsync(
                "Удалить приложение?",
                $"Удалить «{app.Name}» из списка раздельного туннелирования?\nЗапущенные экземпляры не будут затронуты.",
                "УДАЛИТЬ",
                isDestructive: true);
            if (!confirmed) return;

            if (index >= 0 && index < _config.Apps.Count)
            {
                _config.Apps.RemoveAt(index);
                _selectedAppIndex = Math.Min(index, _config.Apps.Count - 1);
                SaveConfig();
                RefreshAppsList();
                await SyncAppIsolationAsync();
            }
        }
    }

    private void OnClearLogsClick(object? sender, RoutedEventArgs e) { _logLines.Clear(); TxtLogs.Text = string.Empty; }
    private async void OnCopyLogsClick(object? sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(TxtLogs.Text) || Clipboard == null) return;
        await Clipboard.SetTextAsync(TxtLogs.Text);
        BtnCopyLogs.Content = "✓ СКОПИРОВАНО";
        await Task.Delay(1500);
        BtnCopyLogs.Content = "КОПИРОВАТЬ";
    }

    private void OnKillOnDisconnectChanged(object? sender, RoutedEventArgs e) { _config.KillAppsOnDisconnect = ChkKillOnDisconnect.IsChecked == true; SaveConfig(); }
    private void OnAutoStartChanged(object? sender, RoutedEventArgs e)
    {
        if (_suppressAutoStartEvent || _isDemoMode) return;
        var enabled = ChkAutoStart.IsChecked == true;
        var ok = _platform.Shell.SetAutoStart(enabled);
        if (ok)
        {
            AppendLog($"[cyberbars] Автозапуск при входе в систему: {(enabled ? "включён" : "отключён")}.");
        }
        else
        {
            _suppressAutoStartEvent = true;
            try { ChkAutoStart.IsChecked = !enabled; }
            finally { _suppressAutoStartEvent = false; }
            AppendLog("[cyberbars] Не удалось изменить настройку автозапуска.");
        }
    }
    private void OnMinToTrayChanged(object? sender, RoutedEventArgs e) { _config.MinimizeToTray = ChkMinToTray.IsChecked == true; SaveConfig(); }
    private void OnAutoPingChanged(object? sender, RoutedEventArgs e) { _config.AutoPingOnConnect = ChkAutoPing.IsChecked == true; SaveConfig(); }
    private void OnRefreshProcsClick(object? sender, RoutedEventArgs e) => RefreshActiveProcesses();
    private async void OnKillAllProcsClick(object? sender, RoutedEventArgs e)
    {
        var active = _runner.GetActiveLaunchedApps();
        if (active.Count == 0 && !_isDemoMode)
        {
            RefreshActiveProcesses();
            return;
        }

        var confirmed = await ShowConfirmAsync(
            "Завершить все процессы?",
            $"Принудительно завершить все запущенные через CyberBars приложения ({active.Count})?\nНесохранённые данные в них могут быть потеряны.",
            "ЗАВЕРШИТЬ ВСЕ",
            isDestructive: true);
        if (!confirmed) return;

        _runner.TerminateLaunchedApps();
        RefreshActiveProcesses();
        AppendLog("[security] Все VPN-процессы завершены.");
    }
    private void OnOpenFolderClick(object? sender, RoutedEventArgs e) => _platform.Shell.OpenFolder(_platform.Paths.DataDirectory);
    private void OnOpenConfigClick(object? sender, RoutedEventArgs e) => _platform.Shell.OpenFile(_configStore.ConfigPath);

    private async Task CheckForUpdatesAsync()
    {
        try
        {
            var currentVersion = typeof(MainWindow).Assembly.GetName().Version ?? new Version(1, 0, 0);
            var update = await UpdateCheckService.CheckForUpdateAsync(currentVersion, _platform.IsMacOs);
            if (update == null || _isDemoMode) return;

            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                _availableUpdate = update;
                TxtUpdateMessage.Text = $"UPDATE {update.TagName}";
                ToolTip.SetTip(UpdateBanner, $"Доступна новая версия CyberBars {update.TagName} (текущая: v{UpdateCheckService.FormatVersion(currentVersion)}) — нажмите, чтобы скачать");
                UpdateBanner.IsVisible = true;
                AppendLog($"[cyberbars] Доступно обновление: {update.TagName} — {update.HtmlUrl}");
            });
        }
        catch { }
    }

    private void OnDownloadUpdateClick(object? sender, RoutedEventArgs e)
    {
        var url = _availableUpdate?.HtmlUrl ?? $"https://github.com/{UpdateCheckService.DefaultOwnerRepo}/releases/latest";
        try
        {
            if (_platform.IsMacOs)
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("open", url) { UseShellExecute = false });
            }
            else
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
            }
        }
        catch (Exception ex)
        {
            AppendLog($"[cyberbars] Не удалось открыть ссылку обновления: {ex.Message}");
        }
    }

    private void OnDismissUpdateClick(object? sender, RoutedEventArgs e)
    {
        UpdateBanner.IsVisible = false;
    }

    private void SaveConfig()
    {
        try { _configStore.Save(_config); }
        catch (Exception ex) { AppendLog($"[cyberbars] Ошибка сохранения config.json: {ex.Message}"); }
    }

    private async Task<bool> ShowModalWithBackdropAsync(Window dlg)
    {
        dlg.Opened += (_, _) => ApplyWindowsRoundedCorners(dlg);
        ModalBackdrop.IsVisible = true;
        try
        {
            return await dlg.ShowDialog<bool>(this);
        }
        finally
        {
            ModalBackdrop.IsVisible = false;
        }
    }

    private async Task<bool> ShowConfirmAsync(string title, string message, string confirmLabel, bool isDestructive = true)
    {
        var win = new Window
        {
            Title = title,
            Width = 440,
            Height = 196,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            SystemDecorations = SystemDecorations.None,
            TransparencyLevelHint = [WindowTransparencyLevel.Transparent],
            Background = Brushes.Transparent,
            ShowInTaskbar = false
        };

        var cancelBtn = new Button { Content = "ОТМЕНА", Width = 108, IsCancel = true };
        cancelBtn.Classes.Add("cyber");
        cancelBtn.Click += (_, _) => win.Close(false);

        var confirmBtn = new Button { Content = confirmLabel, MinWidth = 128, IsDefault = true };
        confirmBtn.Classes.Add("cyber");
        confirmBtn.Classes.Add(isDestructive ? "danger" : "primary");
        confirmBtn.Click += (_, _) => win.Close(true);

        var buttonsPanel = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center,
            Spacing = 8,
            Children = { cancelBtn, confirmBtn }
        };

        var header = new Border
        {
            Background = (IBrush)this.FindResource("BrushBgChrome")!,
            BorderBrush = (IBrush)this.FindResource("BrushBorder")!,
            BorderThickness = new Thickness(0, 0, 0, 1),
            CornerRadius = new CornerRadius(10, 10, 0, 0),
            Padding = new Thickness(16, 0),
            Child = new TextBlock
            {
                Text = $"#  {title.ToUpperInvariant()}",
                FontFamily = (FontFamily)this.FindResource("FontMono")!,
                FontSize = 10.5,
                FontWeight = FontWeight.Bold,
                Foreground = (IBrush)this.FindResource(isDestructive ? "BrushDanger" : "BrushTextSecondary")!,
                VerticalAlignment = VerticalAlignment.Center
            }
        };

        var body = new TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            LineHeight = 18,
            Foreground = (IBrush)this.FindResource("BrushTextSecondary")!,
            Margin = new Thickness(16, 14, 16, 12),
            VerticalAlignment = VerticalAlignment.Center
        };

        var footer = new Border
        {
            Background = (IBrush)this.FindResource("BrushBgChrome")!,
            BorderBrush = (IBrush)this.FindResource("BrushBorder")!,
            BorderThickness = new Thickness(0, 1, 0, 0),
            CornerRadius = new CornerRadius(0, 0, 10, 10),
            Padding = new Thickness(16, 0),
            Child = buttonsPanel
        };

        var layout = new Grid { RowDefinitions = new RowDefinitions("36,*,56") };
        Grid.SetRow(header, 0);
        Grid.SetRow(body, 1);
        Grid.SetRow(footer, 2);
        layout.Children.AddRange([header, body, footer]);

        win.Content = new Border
        {
            BorderBrush = (IBrush)this.FindResource("BrushBorderHover")!,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Background = (IBrush)this.FindResource("BrushBgModal")!,
            Child = layout
        };

        win.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) { e.Handled = true; win.Close(false); }
        };

        return await ShowModalWithBackdropAsync(win);
    }

    private async Task ShowMessageAsync(string title, string message)
    {
        var win = new Window
        {
            Title = title,
            Width = 420,
            Height = 180,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            SystemDecorations = SystemDecorations.None,
            TransparencyLevelHint = [WindowTransparencyLevel.Transparent],
            Background = Brushes.Transparent,
            ShowInTaskbar = false
        };
        var okBtn = new Button { Content = "ОК", Width = 100, IsDefault = true, IsCancel = true, HorizontalAlignment = HorizontalAlignment.Right };
        okBtn.Classes.Add("cyber");
        okBtn.Classes.Add("primary");
        okBtn.Click += (_, _) => win.Close(true);

        var header = new Border
        {
            Background = (IBrush)this.FindResource("BrushBgChrome")!,
            BorderBrush = (IBrush)this.FindResource("BrushBorder")!,
            BorderThickness = new Thickness(0, 0, 0, 1),
            CornerRadius = new CornerRadius(10, 10, 0, 0),
            Padding = new Thickness(16, 0),
            Child = new TextBlock
            {
                Text = $"#  {title.ToUpperInvariant()}",
                FontFamily = (FontFamily)this.FindResource("FontMono")!,
                FontSize = 10.5,
                FontWeight = FontWeight.Bold,
                Foreground = (IBrush)this.FindResource("BrushTextSecondary")!,
                VerticalAlignment = VerticalAlignment.Center
            }
        };

        var body = new TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            LineHeight = 18,
            Foreground = (IBrush)this.FindResource("BrushTextSecondary")!,
            Margin = new Thickness(16, 12, 16, 12),
            VerticalAlignment = VerticalAlignment.Center
        };

        var footer = new Border
        {
            Background = (IBrush)this.FindResource("BrushBgChrome")!,
            BorderBrush = (IBrush)this.FindResource("BrushBorder")!,
            BorderThickness = new Thickness(0, 1, 0, 0),
            CornerRadius = new CornerRadius(0, 0, 10, 10),
            Padding = new Thickness(16, 0),
            Child = okBtn
        };

        var layout = new Grid { RowDefinitions = new RowDefinitions("36,*,56") };
        Grid.SetRow(header, 0);
        Grid.SetRow(body, 1);
        Grid.SetRow(footer, 2);
        layout.Children.AddRange([header, body, footer]);

        win.Content = new Border
        {
            BorderBrush = (IBrush)this.FindResource("BrushBorderHover")!,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Background = (IBrush)this.FindResource("BrushBgModal")!,
            Child = layout
        };

        win.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape || e.Key == Key.Enter) { e.Handled = true; win.Close(true); }
        };

        await ShowModalWithBackdropAsync(win);
    }

    // --- QA Screenshot helpers ---
    internal void ApplyDemoStateForQa()
    {
        _isDemoMode = true;
        SetControlsEnabledForQa(true);
        SetModalPreviewForQa(false);
        UpdateBanner.IsVisible = false;

        TxtSubUrl.Text = "https://example.com:2096/sub/a1b2c3d4e5f6";
        _maskSubUrl = true;
        UpdateSubUrlMaskState();
        SubCipherMask.SetAnimationActive(false);
        TxtTrafficStats.Text = "Использовано: 15.50 ГБ  |  Остаток: 84.50 ГБ  |  Всего: 100.00 ГБ";
        TxtBadgeExpire.Text = "[ДО: 31.12.2026]";
        TxtBadgeServers.Text = "[СЕРВЕРОВ: 3]";
        TxtBadgeSubStatus.Text = "[АКТИВНА]";
        TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushEmeraldDark")!;
        _trafficRatio = 0.155;
        UpdateTrafficBarWidth();

        var demoNodes = new List<ProxyNode>
        {
            new() { Tag = "🇩🇪 Germany — VLESS Reality", Protocol = "vless", Server = "1.2.3.4", Port = 443 },
            new() { Tag = "🇳🇱 Netherlands — Hysteria2", Protocol = "hysteria2", Server = "5.6.7.8", Port = 443 },
            new() { Tag = "🇫🇮 Finland — VLESS XHTTP", Protocol = "vless", Server = "9.10.11.12", Port = 443 }
        };
        _config.CachedNodes = demoNodes;
        PopulateServers(demoNodes, demoNodes[0].Tag);
        BtnPing.Content = "⚡ 42 мс";
        BtnPing.Foreground = (IBrush)this.FindResource("BrushEmerald")!;
        UpdateStatusUi(VpnState.Connected);
        TxtVersion.Text = "sing-box 1.14.12 · xray";
        TxtVersion.Foreground = (IBrush)this.FindResource("BrushTextMuted")!;

        _config.Apps = _platform.IsMacOs
            ? [
                new AppEntry { Name = "Google Chrome", ExePath = "/Applications/Google Chrome.app", MatchMode = AppMatchMode.Folder, ServerTag = string.Empty },
                new AppEntry { Name = "Discord", ExePath = "/Applications/Discord.app", MatchMode = AppMatchMode.Folder, ServerTag = "🇳🇱 Netherlands — Hysteria2" },
                new AppEntry { Name = "Telegram", ExePath = "/Applications/Telegram.app", MatchMode = AppMatchMode.Folder, ServerTag = "🇫🇮 Finland — VLESS XHTTP" }
            ]
            : [
                new AppEntry { Name = "Google Chrome", ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", MatchMode = AppMatchMode.Folder, ServerTag = string.Empty },
                new AppEntry { Name = "Discord", ExePath = @"C:\Users\User\AppData\Local\Discord\Discord.exe", MatchMode = AppMatchMode.Folder, ServerTag = "🇳🇱 Netherlands — Hysteria2" },
                new AppEntry { Name = "Telegram", ExePath = @"C:\Program Files\Telegram Desktop\Telegram.exe", MatchMode = AppMatchMode.Folder, ServerTag = "🇫🇮 Finland — VLESS XHTTP" }
            ];
        _selectedAppIndex = 0;
        RefreshAppsList();
        if (_appActionButtons.Count > 0)
            ApplyAppActionButtonStyle(_appActionButtons[0].ActionButton, isRunning: true);

        _logLines.Clear();
        _logLines.Add("INFO[0001] sing-box started (v1.14.12, tun mode, dns-remote enabled)");
        _logLines.Add("INFO[0002] outbound/vless[germany-reality]: handshake ok (42ms)");
        for (var i = 3; i <= 22; i++)
            _logLines.Add($"INFO[{i:D4}] router: match process_path_regex=\"(?i)Google Chrome\" -> proxy");
        TxtLogs.Text = string.Join(Environment.NewLine, _logLines);

        ActiveProcsPanel.Children.Clear();
        var mono = (FontFamily)this.FindResource("FontMono")!;
        var fg = (IBrush)this.FindResource("BrushTextPrimary")!;
        var emerald = (IBrush)this.FindResource("BrushEmeraldDark")!;
        ActiveProcsPanel.Children.Add(new TextBlock { Text = "[PID 14820]  chrome.exe     ·  TUNNELLED  ·  Germany — VLESS Reality", FontFamily = mono, FontSize = 11, Foreground = fg });
        ActiveProcsPanel.Children.Add(new TextBlock { Text = "[PID 19204]  Discord.exe    ·  TUNNELLED  ·  Germany — VLESS Reality", FontFamily = mono, FontSize = 11, Foreground = fg });
        ActiveProcsPanel.Children.Add(new TextBlock { Text = "[PID 20411]  Telegram.exe   ·  TUNNELLED  ·  Germany — VLESS Reality", FontFamily = mono, FontSize = 11, Foreground = emerald });
    }

    internal void ApplyEmptyStateForQa()
    {
        _isDemoMode = true;
        SetControlsEnabledForQa(true);
        SetModalPreviewForQa(false);

        TxtSubUrl.Text = string.Empty;
        UpdateSubUrlMaskState();
        TxtTrafficStats.Text = "Подписка не загружена";
        TxtBadgeExpire.Text = "[ДО: —]";
        TxtBadgeServers.Text = "[СЕРВЕРОВ: 0]";
        TxtBadgeSubStatus.Text = "[НЕТ ДАННЫХ]";
        TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushTextMuted")!;
        _trafficRatio = 0;
        UpdateTrafficBarWidth();

        CmbServers.ItemsSource = null;
        BtnPing.Content = "⚡ ПИНГ";
        BtnPing.Foreground = (IBrush)this.FindResource("BrushTextPrimary")!;
        UpdateStatusUi(VpnState.Disconnected);

        _config.Apps = [];
        _selectedAppIndex = -1;
        RefreshAppsList();
    }

    internal void ApplyErrorStateForQa()
    {
        _isDemoMode = true;
        SetModalPreviewForQa(false);

        TxtSubUrl.Text = "https://invalid-host.example:2096/sub/expired";
        _maskSubUrl = false;
        UpdateSubUrlMaskState();
        TxtTrafficStats.Text = "Ошибка: не удалось подключиться к серверу подписки (timeout 10s)";
        TxtBadgeExpire.Text = "[ДО: —]";
        TxtBadgeServers.Text = "[СЕРВЕРОВ: 0]";
        TxtBadgeSubStatus.Text = "[ОШИБКА]";
        TxtBadgeSubStatus.Foreground = (IBrush)this.FindResource("BrushDanger")!;
        _trafficRatio = 0;
        UpdateTrafficBarWidth();

        CmbServers.ItemsSource = null;
        BtnPing.Content = "⚡ FAIL";
        BtnPing.Foreground = (IBrush)this.FindResource("BrushDanger")!;
        UpdateStatusUi(VpnState.Error);
        TxtVersion.Text = $"{_platform.Paths.SingBoxBinaryName} не найден";
        TxtVersion.Foreground = (IBrush)this.FindResource("BrushDanger")!;

        SetControlsEnabledForQa(false);
        SwitchTab(0);
    }

    private void SetControlsEnabledForQa(bool enabled)
    {
        CmbServers.IsEnabled = enabled;
        BtnPing.IsEnabled = enabled;
        BtnConnect.IsEnabled = enabled;
        BtnAddApp.IsEnabled = enabled;
    }

    internal void ApplyUpdateBannerForQa()
    {
        ApplyDemoStateForQa();
        TxtUpdateMessage.Text = "UPDATE v1.1.0";
        UpdateBanner.IsVisible = true;
    }

    internal void SetModalPreviewForQa(bool visible, Control? modalCard = null)
    {
        ModalBackdrop.IsVisible = visible;
        ModalPreviewHost.Content = visible ? modalCard : null;
        ModalPreviewHost.IsVisible = visible;
    }
}
