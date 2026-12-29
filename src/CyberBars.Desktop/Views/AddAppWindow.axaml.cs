using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using CyberBars.Core.Models;

namespace CyberBars.Desktop.Views;

public enum AppModalAction
{
    Cancel,
    Save,
    Delete
}

public partial class AddAppWindow : Window
{
    public sealed class ServerChoiceItem
    {
        public string Tag { get; init; } = string.Empty;
        public string Label { get; init; } = string.Empty;
        public override string ToString() => Label;
    }

    private readonly string _exePath;
    private AppMatchMode _selectedMode;

    public string AppName => string.IsNullOrWhiteSpace(TxtName.Text)
        ? Path.GetFileNameWithoutExtension(_exePath)
        : TxtName.Text.Trim();

    public AppMatchMode SelectedMode => _selectedMode;
    public string SelectedServerTag => (CmbAppServer.SelectedItem as ServerChoiceItem)?.Tag ?? string.Empty;
    public AppModalAction ResultAction { get; private set; } = AppModalAction.Cancel;
    public bool Confirmed => ResultAction == AppModalAction.Save;

    public AddAppWindow() : this("/Applications/Example.app", AppMatchMode.Folder, 0, 0) { }

    public AddAppWindow(string exePath, AppMatchMode defaultMode, int stepIndex = 0, int stepTotal = 0)
        : this(exePath, Path.GetFileNameWithoutExtension(exePath), defaultMode, defaultMode, string.Empty, null, isEditMode: false, stepIndex, stepTotal)
    {
    }

    public AddAppWindow(AppEntry existingApp, IReadOnlyList<ProxyNode>? availableNodes = null, AppMatchMode? recommendedMode = null)
        : this(existingApp.ExePath, existingApp.Name, existingApp.MatchMode, recommendedMode ?? existingApp.MatchMode, existingApp.ServerTag, availableNodes, isEditMode: true, stepIndex: 0, stepTotal: 0)
    {
    }

    private AddAppWindow(
        string exePath,
        string initialName,
        AppMatchMode currentMode,
        AppMatchMode recommendedMode,
        string initialServerTag,
        IReadOnlyList<ProxyNode>? availableNodes,
        bool isEditMode,
        int stepIndex,
        int stepTotal)
    {
        InitializeComponent();
        _exePath = exePath;
        _selectedMode = currentMode;

        if (isEditMode)
        {
            TxtTitle.Text = "#  НАСТРОЙКА ПРИЛОЖЕНИЯ";
            BtnConfirm.Content = "СОХРАНИТЬ";
            BtnDelete.IsVisible = true;
        }
        else
        {
            TxtTitle.Text = stepTotal > 1
                ? $"#  ДОБАВИТЬ ПРИЛОЖЕНИЕ ({stepIndex} из {stepTotal})"
                : "#  ДОБАВИТЬ ПРИЛОЖЕНИЕ";
            BtnConfirm.Content = "ДОБАВИТЬ";
            BtnDelete.IsVisible = false;
        }

        TxtName.Text = initialName;
        TxtPath.Text = exePath;
        ToolTip.SetTip(TxtPath, exePath);
        DescName.Text = $"Любой процесс с именем «{Path.GetFileName(exePath)}» независимо от папки запуска.";

        BadgeAutoFolder.IsVisible = recommendedMode == AppMatchMode.Folder;
        BadgeAutoPath.IsVisible = recommendedMode == AppMatchMode.Path;
        BadgeAutoName.IsVisible = recommendedMode == AppMatchMode.Name;

        var serverChoices = new List<ServerChoiceItem>
        {
            new() { Tag = string.Empty, Label = "По умолчанию (главный сервер)" }
        };
        if (availableNodes != null)
        {
            foreach (var n in availableNodes)
                serverChoices.Add(new ServerChoiceItem { Tag = n.Tag, Label = n.ToString() });
        }
        CmbAppServer.ItemsSource = serverChoices;
        var selIdx = !string.IsNullOrWhiteSpace(initialServerTag)
            ? serverChoices.FindIndex(c => c.Tag.Equals(initialServerTag, StringComparison.OrdinalIgnoreCase))
            : 0;
        CmbAppServer.SelectedIndex = selIdx >= 0 ? selIdx : 0;

        UpdateSelectionVisuals();

        Opened += (_, _) =>
        {
            TxtName.Focus();
            TxtName.SelectAll();
        };

        KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                e.Handled = true;
                ResultAction = AppModalAction.Cancel;
                Close(false);
            }
            else if (e.Key == Key.Enter)
            {
                var focused = FocusManager?.GetFocusedElement();
                if (focused == BtnCancel || focused == BtnDelete)
                    return;
                e.Handled = true;
                ResultAction = AppModalAction.Save;
                Close(true);
            }
            else if (e.Key == Key.Down || e.Key == Key.Up)
            {
                if (CmbAppServer.IsDropDownOpen || CmbAppServer.IsFocused || TxtName.IsFocused)
                    return;
                e.Handled = true;
                _selectedMode = e.Key == Key.Down
                    ? (AppMatchMode)(((int)_selectedMode + 1) % 3)
                    : (AppMatchMode)(((int)_selectedMode + 2) % 3);
                UpdateSelectionVisuals();
            }
        };
    }

    private void UpdateSelectionVisuals()
    {
        ApplyCard(CardFolder, DotFolder, TitleFolder, _selectedMode == AppMatchMode.Folder);
        ApplyCard(CardPath, DotPath, TitlePath, _selectedMode == AppMatchMode.Path);
        ApplyCard(CardName, DotName, TitleName, _selectedMode == AppMatchMode.Name);
    }

    private void ApplyCard(Border card, Avalonia.Controls.Shapes.Ellipse dot, TextBlock title, bool selected)
    {
        var emerald = (IBrush)this.FindResource("BrushEmerald")!;
        var emeraldDark = (IBrush)this.FindResource("BrushEmeraldDark")!;
        var emeraldTint = (IBrush)this.FindResource("BrushEmeraldTint")!;
        var bgCard = (IBrush)this.FindResource("BrushBgCard")!;
        var border = (IBrush)this.FindResource("BrushBorder")!;
        var textPrimary = (IBrush)this.FindResource("BrushTextPrimary")!;
        var textMuted = (IBrush)this.FindResource("BrushTextMuted")!;

        card.Background = selected ? emeraldTint : bgCard;
        card.BorderBrush = selected ? emeraldDark : border;
        dot.Stroke = selected ? emerald : textMuted;
        dot.Fill = selected ? emerald : Brushes.Transparent;
        title.Foreground = selected ? emerald : textPrimary;
    }

    internal Control DetachCardForPreview()
    {
        var card = ModalRoot;
        Content = null;
        card.Width = Width;
        card.Height = Height;
        return card;
    }

    private void OnTitleBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
            BeginMoveDrag(e);
    }

    private void OnSelectFolder(object? sender, PointerPressedEventArgs e) { _selectedMode = AppMatchMode.Folder; UpdateSelectionVisuals(); }
    private void OnSelectPath(object? sender, PointerPressedEventArgs e) { _selectedMode = AppMatchMode.Path; UpdateSelectionVisuals(); }
    private void OnSelectName(object? sender, PointerPressedEventArgs e) { _selectedMode = AppMatchMode.Name; UpdateSelectionVisuals(); }
    private void OnCardFolderKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Space) { e.Handled = true; _selectedMode = AppMatchMode.Folder; UpdateSelectionVisuals(); }
    }
    private void OnCardPathKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Space) { e.Handled = true; _selectedMode = AppMatchMode.Path; UpdateSelectionVisuals(); }
    }
    private void OnCardNameKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Space) { e.Handled = true; _selectedMode = AppMatchMode.Name; UpdateSelectionVisuals(); }
    }
    private void OnCancelClick(object? sender, RoutedEventArgs e) { ResultAction = AppModalAction.Cancel; Close(false); }
    private void OnConfirmClick(object? sender, RoutedEventArgs e) { ResultAction = AppModalAction.Save; Close(true); }
    private void OnDeleteClick(object? sender, RoutedEventArgs e) { ResultAction = AppModalAction.Delete; Close(true); }
}
