using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using static WormKiller.ControlsFactory;

namespace WormKiller;

internal sealed partial class ProtectionForm
{
    readonly TextBox address = new()
    {
        Width = 250, MaxLength = 253, BackColor = Theme.Panel, ForeColor = Theme.Text,
        PlaceholderText = "IP / domain", RightToLeft = RightToLeft.No, Margin = new Padding(4, 8, 4, 3)
    };

    Control AddressRow() => Row(address, Button("حظر IP…", () => ChangeAddress(true)),
        Button("رفع حظر IP…", () => ChangeAddress(false)), Button("حظر نطاق DNS…", () => Domain(true)),
        Button("رفع حظر DNS…", () => Domain(false)));

    void PickPeer(bool confirm)
    {
        var c = Selected();
        if (c != null) PickAddress(c.Tcp.RemoteAddress, confirm);
    }

    void PickAddress(string ip, bool confirm)
    {
        address.Text = ip;
        pages.SelectedIndex = 1;
        if (confirm) ChangeAddress(true);
    }

    void ChangeAddress(bool add)
    {
        try
        {
            var ip = BlockRule.NormalizeAddress(address.Text);
            var plan = BlockRule.ForAddress(ip, Direction.Both);
            if (!Confirm(this, $"{(add ? "حظر" : "إلغاء حظر")} {ip} • {(add ? ports.Duration.Text : "كل المدد")}\n" +
                "ينطبق على الوارد والصادر لكل البرامج وكل المنافذ. قد تتأثر خدمات أخرى على نفس العنوان." +
                (add ? "\nلتغيير المدة اختر «لا» ثم عدّل المدة في تبويب الحظر." : ""))) return;
            long expiry = ports.Expiry;
            if (add) plan = plan.Select(r => r.Timed(expiry)).ToArray();
            else plan = Firewall.ListOwned().Where(x => x.Address == ip).ToArray();
            if (plan.Length == 0) throw new InvalidOperationException("لا يوجد حظر مطابق من الأداة.");
            Firewall.Change(plan, add);
            monitor.History.Log("جدار الحماية", ip, add ? "حظر • " + ports.Duration.Text : "رُفع الحظر");
            ReadRules();
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "جدار حماية Windows"); }
    }

    void Domain(bool add) => Run(async () =>
    {
        string host = DomainFirewall.Normalize(address.Text);
        if (!Confirm(this, $"{(add ? "حظر صادر دائم للاسم المحدد" : "رفع حظر الاسم المحدد")} • {host}؟\n" +
            "يعتمد على دعم Windows لتصفية DNS الديناميكية. قد تتشارك عدة مواقع عنوانًا واحدًا. لرفع الحظر أدخل الاسم نفسه.")) return;
        await DomainFirewall.Change(host, add);
        monitor.History.Log("جدار الحماية", host, add ? "حظر DNS" : "رفع حظر DNS");
        if (!IsDisposed) { ReadRules(); MessageBox.Show(this, "اكتمل تغيير قاعدة DNS في جدار حماية Windows."); }
    });

    void PastServers()
    {
        using var dialog = new Form
        {
            Text = "سجل السيرفرات واستخدام التطبيقات", Font = Font, StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(975, 500), RightToLeftLayout = true, RightToLeft = RightToLeft.Yes,
            BackColor = Theme.Bg, ForeColor = Theme.Text
        };
        var seen = Grid(("آخر اتصال", 175), ("الوجهة", 230), ("المنفذ", 80), ("البروتوكول", 90), ("البرنامج", 180), ("المسار", 390), ("ملاحظة", 360));
        var usage = Grid(("البرنامج", 200), ("إرسال (بايت)", 155), ("استقبال (بايت)", 155), ("المسار", 475));
        var search = new TextBox { Width = 215, PlaceholderText = "ابحث بالبرنامج أو العنوان" };
        var book = monitor.Servers;
        void Filter()
        {
            Fill(seen, book.Recent.Where(p => p.Key.Contains(search.Text.Trim(), StringComparison.OrdinalIgnoreCase))
                .Select(p => new ListViewItem(new[] { p.Last.ToString("G"), p.Address, p.Port.ToString(), p.Protocol,
                    p.App, p.Image, p.Reason }) { Tag = p, Name = p.Key }));
            Fill(usage, book.Usage.Select(t => new ListViewItem(new[] { t.App, t.Sent.ToString("N0"),
                t.Received.ToString("N0"), t.Image })));
        }
        search.TextChanged += (_, _) => Filter();
        Filter();
        var tabs = new TabControl { Dock = DockStyle.Fill, RightToLeftLayout = true };
        tabs.TabPages.Add("آخر 2000 وجهة خلال أسبوع");
        tabs.TabPages[0].Controls.Add(seen);
        tabs.TabPages.Add("استخدام TCP المرصود خلال الجلسة");
        tabs.TabPages[1].Controls.Add(usage);
        var audit = Button("استيراد سجل Windows…", () => { });
        audit.Click += async (_, _) =>
        {
            if (!Confirm(dialog, "استيراد وجهات TCP وUDP الصادرة من آخر 1000 حدث 5156 خلال الساعة الماضية؟ يتطلب أن يكون تدقيق الاتصالات مفعّلًا مسبقًا. تُحفظ الوجهات محليًا لمدة أسبوع.")) return;
            audit.Enabled = false;
            try
            {
                int count = await System.Threading.Tasks.Task.Run(() => book.ReadAudit(monitor.Intel));
                if (dialog.IsDisposed) return;
                tabs.SelectedIndex = 0;
                Filter();
                MessageBox.Show(dialog, count == 0 ? "لم تتوفر أحداث صادرة مدعومة في السجل." : $"وجهات السجل المتاحة • {count}");
            }
            catch (Exception e) { if (!dialog.IsDisposed) MessageBox.Show(dialog, "تعذّرت قراءة سجل الأمان. " + e.Message); }
            finally { if (!dialog.IsDisposed) audit.Enabled = true; }
        };
        var bar = Row(search, Button("تحديث", Filter), audit, Button("حظر الوجهة…", () =>
        {
            if (tabs.SelectedIndex != 0 || seen.SelectedItems.Count == 0) return;
            dialog.Tag = ((Peer)seen.SelectedItems[0].Tag).Address;
            dialog.DialogResult = DialogResult.OK;
        }, true), Note("تظهر فقط العدادات المتاحة منذ بدء الرصد."));
        bar.Dock = DockStyle.Top;
        dialog.Controls.Add(tabs);
        dialog.Controls.Add(bar);
        if (dialog.ShowDialog(this) == DialogResult.OK) PickAddress((string)dialog.Tag, true);
    }
}
