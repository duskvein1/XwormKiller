using System;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Windows.Forms;

namespace WormKiller;

internal static class ControlsFactory
{
    internal static Button Button(string text, Action action, bool accent = false)
    {
        var button = new Button
        {
            Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlatStyle = FlatStyle.Flat, Padding = new Padding(6, 2, 6, 2),
            BackColor = accent ? Theme.Accent : Theme.Card, ForeColor = accent ? Theme.Ink : Theme.Text
        };
        button.FlatAppearance.BorderColor = accent ? Theme.Accent : Theme.Border;
        button.Click += (_, _) => action();
        return button;
    }

    internal static Label Note(string text) => new()
    {
        Text = text, AutoSize = true, ForeColor = Theme.Muted, Padding = new Padding(3, 7, 3, 3)
    };

    internal static bool Confirm(IWin32Window owner, string text) => MessageBox.Show(owner, text,
        "XwormKiller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2,
        MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign) == DialogResult.Yes;
}

internal sealed class PortControls : FlowLayoutPanel
{
    readonly ComboBox port = new() { Width = 91, MaxLength = 20, RightToLeft = RightToLeft.No };
    readonly ComboBox protocol = new() { Width = 80 };
    readonly ComboBox direction = new() { Width = 145 };
    internal event Action Changed;

    internal PortControls()
    {
        Dock = DockStyle.Fill;
        AutoSize = true;
        Margin = Padding.Empty;
        foreach (var box in new[] { port, protocol, direction })
        {
            box.BackColor = Theme.Panel;
            box.ForeColor = Theme.Text;
            box.Margin = new Padding(3, 8, 3, 3);
            box.FlatStyle = FlatStyle.Flat;
            if (box != port) box.DropDownStyle = ComboBoxStyle.DropDownList;
        }
        port.Items.AddRange(NetworkInspector.RatPorts.Concat(new[] { 8080, 3306, 3389, 5900 })
            .Distinct().OrderBy(p => p).Select(p => p.ToString()).Cast<object>().ToArray());
        protocol.Items.AddRange(new object[] { "TCP", "UDP" });
        direction.Items.AddRange(new object[] { "وارد محلي", "صادر إلى الوجهة", "الاتجاهان" });
        protocol.SelectedIndex = 0;
        direction.SelectedIndex = 2;
        Controls.AddRange(new Control[] { ControlsFactory.Note("المنفذ"), port, protocol, direction,
            ControlsFactory.Button("حظر المنفذ…", () => Change(true), true),
            ControlsFactory.Button("إلغاء الحظر…", () => Change(false)) });
    }

    internal void SetRemote(int value)
    {
        port.Text = value.ToString(CultureInfo.InvariantCulture);
        protocol.SelectedIndex = 0;
        direction.SelectedIndex = 1;
    }

    void Change(bool add)
    {
        if (!BlockRule.TryPort(port.Text, out int value))
        {
            MessageBox.Show(this, "أدخل رقم منفذ بين 1 و65535.", "XwormKiller");
            return;
        }
        string action = add ? "حظر" : "إلغاء حظر";
        string text = $"{action} المنفذ {value} • {protocol.Text} • {direction.Text}؟\n" +
            "تنطبق القواعد على جميع البرامج. الوارد يطابق المنفذ المحلي والصادر يطابق منفذ الوجهة. قد تتأثر خدمات سليمة.";
        if (!ControlsFactory.Confirm(this, text)) return;
        try
        {
            Firewall.Change(BlockRule.ForPort(value, protocol.SelectedIndex == 0 ? 6 : 17,
                (Direction)(direction.SelectedIndex + 1)), add);
            Changed?.Invoke();
            MessageBox.Show(this, $"اكتمل ضبط قواعد الأداة للمنفذ {value}.", "جدار حماية Windows");
        }
        catch (Exception e) { MessageBox.Show(this, e.Message, "تعذّر ضبط القواعد • راجع جدار الحماية"); }
    }
}
