using System.Windows;
using SmartNetworkTrafficAnalyzer.UI.Models;
using SmartNetworkTrafficAnalyzer.UI.Resources;
using SmartNetworkTrafficAnalyzer.UI.ViewModels;

namespace SmartNetworkTrafficAnalyzer.UI;

/// <summary>
/// Interaction logic for MainWindow.xaml
/// </summary>
public partial class MainWindow : Window
{
    // ==================== REFACTORING TECHNIQUE 1: Introduce Constant ====================
    private const int SummaryWindowWidth = 550;
    private const int SummaryWindowHeight = 650;
    private const int SummaryContentPadding = 16;
    private const double SummaryTextFontSize = 13;
    private const double SummaryTextLineHeight = 22;
    private const string SummaryFontFamily = "Segoe UI";

    public MainWindow()
    {
        InitializeComponent();
    }

    // ==================== REFACTORING TECHNIQUE 2: Rename ====================
    // `Vm` renamed to `ViewModel` for better clarity
    private MainViewModel ViewModel => (MainViewModel)DataContext;

    private async void OllamaModelComboBox_OnDropDownOpened(object sender, EventArgs e)
    {
        await ViewModel.RefreshOllamaModelsAsync();
    }

    private async void ReanalyzeSelection_OnClick(object sender, RoutedEventArgs e)
    {
        await ViewModel.ReanalyzeSelectedConnectionAsync();
    }

    private void LanguageToggle_OnClick(object sender, RoutedEventArgs e)
    {
        ViewModel.ToggleLanguage();
    }

    private void Summary_OnClick(object sender, RoutedEventArgs e)
    {
        var summaryText = ViewModel.GenerateSummary();
        // ==================== REFACTORING TECHNIQUE 3: Extract Method ====================
        ShowSummaryWindow(summaryText);
    }

    private async void ScanIp_OnClick(object sender, RoutedEventArgs e)
    {
        await ViewModel.ScanSelectedIpAsync();
    }

    private void CopyIp_OnClick(object sender, RoutedEventArgs e)
    {
        // ==================== REFACTORING TECHNIQUE 4 & 5: Extract Method for clipboard and selection ====================
        CopySelectedItemProperty(item => item.RemoteIp);
    }

    private void CopyHostname_OnClick(object sender, RoutedEventArgs e)
    {
        CopySelectedItemProperty(item => item.Hostname, allowEmpty: false);
    }

    private void CopyProcessName_OnClick(object sender, RoutedEventArgs e)
    {
        CopySelectedItemProperty(item => item.ProcessName);
    }

    private void CopyPid_OnClick(object sender, RoutedEventArgs e)
    {
        CopySelectedItemProperty(item => item.ProcessId.ToString());
    }

    // ==================== REFACTORING TECHNIQUE 3: Extract Method (Summary Window) ====================
    private void ShowSummaryWindow(string summaryText)
    {
        var summaryWindow = new Window
        {
            Title = Loc.I.SummaryTitle,
            Width = SummaryWindowWidth,
            Height = SummaryWindowHeight,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            Content = new System.Windows.Controls.ScrollViewer
            {
                Padding = new Thickness(SummaryContentPadding),
                Content = new System.Windows.Controls.TextBlock
                {
                    Text = summaryText,
                    TextWrapping = TextWrapping.Wrap,
                    FontFamily = new System.Windows.Media.FontFamily(SummaryFontFamily),
                    FontSize = SummaryTextFontSize,
                    LineHeight = SummaryTextLineHeight
                }
            }
        };
        summaryWindow.ShowDialog();
    }

    // ==================== REFACTORING TECHNIQUE 4 & 5: Extract Method (Clipboard + Selection Helper) ====================
    private void CopySelectedItemProperty(Func<ConnectionItem, string> propertySelector, bool allowEmpty = true)
    {
        // ==================== REFACTORING TECHNIQUE 5 (helper): Safe selection retrieval ====================
        if (!TryGetSelectedConnection(out var selectedItem))
            return;

        var valueToCopy = propertySelector(selectedItem);
        if (!allowEmpty && string.IsNullOrWhiteSpace(valueToCopy))
            return;

        Clipboard.SetText(valueToCopy);
    }

    private bool TryGetSelectedConnection(out ConnectionItem? selectedItem)
    {
        selectedItem = grid.SelectedItem as ConnectionItem;
        return selectedItem != null;
    }
}
