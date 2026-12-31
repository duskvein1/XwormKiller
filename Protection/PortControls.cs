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
    readonly ComboBox port = new() { Width = 127, MaxLength = 20, RightToLeft = RightToLeft.No };
    readonly ComboBox protocol = new() { Width = 80 };
    readonly ComboBox direction = new() { Width = 145 };
    internal event Action Changed;
    internal ComboBox Duration { get; } = new() { Width = 110, DropDownStyle = ComboBoxStyle.DropDownList,
        BackColor = Theme.Panel, ForeColor = Theme.Text, FlatStyle = FlatStyle.Flat, Margin = new Padding(3, 8, 3, 3) };
    internal long Expiry => Duration.SelectedIndex <= 0 ? 0 : DateTimeOffset.UtcNow.AddMinutes(
        new[] { 0, 15, 60, 1440 }[Duration.SelectedIndex]).ToUnixTimeSeconds();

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
        Duration.Items.AddRange(new object[] { "دائم", "15 دقيقة", "ساعة", "يوم" });
        Duration.SelectedIndex = 0;
        protocol.SelectedIndex = 0;
        direction.SelectedIndex = 2;
        Controls.AddRange(new Control[] { ControlsFactory.Note("منفذ أو نطاق"), port, protocol, direction, Duration,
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
        if (!BlockRule.TryRange(port.Text, out int value, out int last))
        {
            MessageBox.Show(this, "أدخل منفذًا أو نطاقًا تصاعديًا من 1 إلى 65535 مثل 8000-8010.", "XwormKiller");
            return;
        }
        string action = add ? "حظر" : "إلغاء حظر";
        string text = $"{action} المنافذ {port.Text} • {protocol.Text} • {direction.Text} • {(add ? Duration.Text : "كل المدد")}؟\n" +
            "تنطبق القواعد على جميع البرامج. الوارد يطابق المنفذ المحلي والصادر يطابق منفذ الوجهة. قد تتأثر خدمات سليمة.";
        if (!ControlsFactory.Confirm(this, text)) return;
        try
        {
            int type = protocol.SelectedIndex == 0 ? 6 : 17;
            var side = (Direction)(direction.SelectedIndex + 1);
            long until = Expiry;
            var plan = add ? BlockRule.ForPort(value, type, side, last).Select(r => r.Timed(until)).ToArray() :
                Firewall.ListOwned().Where(r => r.Protocol == type && r.Port == value &&
                    Math.Max(r.Port, r.LastPort) == last && side.HasFlag(r.Direction)).ToArray();
            if (plan.Length == 0) throw new InvalidOperationException("لا توجد قاعدة مطابقة.");
            Firewall.Change(plan, add);
            Changed?.Invoke();
            MessageBox.Show(this, $"اكتمل ضبط قواعد الأداة للمنافذ {port.Text}.", "جدار حماية Windows");
        }
        catch (Exception e) { MessageBox.Show(this, e.Message, "تعذّر ضبط القواعد • راجع جدار الحماية"); }
    }
}
