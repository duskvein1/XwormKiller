using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using static WormKiller.ControlsFactory;

namespace WormKiller;

internal sealed partial class ProtectionForm
{
    readonly ListView sources = Grid(("المصدر", 155), ("الحالة", 115), ("مؤشرات محلية", 135),
        ("آخر تحديث محلي", 180), ("الاستخدام", 440));
    readonly TextBox feedKey = new() { Width = 230, UseSystemPasswordChar = true, PlaceholderText = "abuse.ch Auth-Key",
        BackColor = Theme.Panel, ForeColor = Theme.Text, RightToLeft = RightToLeft.No, MaxLength = 256 };
    readonly CheckBox daily = new() { Text = "تحديث يومي", AutoSize = true };

    void BuildSources()
    {
        daily.Checked = monitor.Updates.Daily;
        Page("المصادر", sources,
            Row(Button("تفعيل أو تعطيل", ToggleSource), Button("استيراد…", ImportSource),
                Button("الرجوع للسابق…", UndoSource), Button("تحديث العرض", RefreshSources)),
            Row(feedKey, daily, Button("حفظ الجدولة", SaveDaily), Button("تحديث الآن…", FetchSources, true)),
            Note("تُحفظ مفاتيح التحديث اليومي مشفّرة لحساب Windows الحالي. يدويًا يبقى المفتاح في الذاكرة فقط."),
            Note("استورد بصمة SHA256 أو عنوانًا أو رابطًا في كل سطر. لا تؤدي المطابقة بمفردها إلى الحذف."));
        pages.SelectedIndexChanged += (_, _) =>
        {
            if (pages.SelectedTab?.Text == "المصادر") RefreshSources();
        };
    }

    void RefreshSources() => Run(ShowSources);

    async Task ShowSources()
    {
        var list = await Task.Run(() =>
        {
            try { monitor.Rules.Load(); } catch (Exception e) { monitor.History.Log("YARA-X", "المحرك", e.Message); }
            return monitor.Intel.Sources();
        });
        if (IsDisposed) return;
        Fill(sources, list.Select(s =>
        {
            string detail = s.Name switch
            {
                "MalwareBazaar" => "بصمات حديثة • يتطلب مفتاح abuse.ch للتنزيل",
                "URLhaus" => "روابط توزيع البرامج الضارة • تحديث حديث",
                "ThreatFox" => "نطاقات وعناوين ومؤشرات حديثة للشبكة",
                "NSRL" => "مرجع معروف للمقارنة • استيراد RDSv3 أو نص",
                "Po7" => "قائمة محلية مخصصة • استيراد يدوي",
                "ClamAV" => ClamEngine.Available ? "مثبّت • فحص محلي وتحديث freshclam" : "يلزم تثبيت المحرك الرسمي أولًا",
                "YARA-X" => monitor.Rules.Status,
                _ => "استعلام بالبصمة عند الطلب فقط من فحص ملف أو نتائج الفحص العميق"
            };
            string total = s.Name switch { "YARA-X" => monitor.Rules.Count.ToString(),
                "ClamAV" or "VirusTotal" => "—", _ => s.Count.ToString("N0") };
            string updated = s.Updated == 0 ? "—" : DateTimeOffset.FromUnixTimeSeconds(s.Updated).LocalDateTime.ToString("g");
            return new ListViewItem(new[] { s.Name, s.Enabled ? "مفعّل" : "معطّل", total, updated, detail })
                { Name = s.Name, Tag = s, ForeColor = s.Enabled ? Theme.Text : Theme.Muted };
        }));
    }

    SourceInfo ChosenSource()
    {
        if (sources.SelectedItems.Count == 1) return (SourceInfo)sources.SelectedItems[0].Tag;
        MessageBox.Show(this, "اختر مصدرًا أولًا.");
        return null;
    }

    void ToggleSource()
    {
        var s = ChosenSource();
        if (s == null) return;
        Run(async () =>
        {
            if (s.Name == "ClamAV" && !s.Enabled && !ClamEngine.Available)
                throw new InvalidOperationException("ثبّت ClamAV في Program Files قبل التفعيل.");
            if (s.Name == "ClamAV" && !s.Enabled && !Confirm(this, "يشغّل الفحص العميق محرك ClamAV لكل ملف، وقد يستغرق ذلك وقتًا طويلًا. تفعيل المحرك؟")) return;
            monitor.Intel.Enable(s.Name, !s.Enabled);
            await ShowSources();
        });
    }

    void ImportSource()
    {
        var s = ChosenSource();
        if (s == null) return;
        if (s.Name == "YARA-X") { pages.SelectedIndex = 6; Import(); return; }
        if (s.Name is "ClamAV" or "VirusTotal")
        { MessageBox.Show(this, "هذا المزوّد يدير قاعدة بياناته بنفسه."); return; }
        using var dialog = new OpenFileDialog { Filter = s.Name == "NSRL" ?
            "NSRL|*.db;*.sqlite;*.sqlite3;*.txt" : "Indicators|*.txt;*.list" };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        string path = dialog.FileName;
        Run(async () =>
        {
            using var input = File.OpenRead(path);
            var hash = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(input, closing.Token));
            if (IsDisposed || !Confirm(this, $"استبدال قائمة {s.Name} بمصدر موثوق؟ تحقّق من البصمة قبل الاستيراد.\n{path}\n{hash}")) return;
            if (s.Name == "NSRL" && Path.GetFullPath(path).Equals(Path.Combine(monitor.Folder, "indicators.db"), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("اختر قاعدة NSRL مستقلة.");
            await Task.Run(() => monitor.Intel.Replace(s.Name,
                s.Name == "NSRL" && !path.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ?
                    IntelStore.ReadNsrl(path) : IntelStore.ReadText(path)));
            await ShowSources();
        });
    }

    void UndoSource()
    {
        var s = ChosenSource();
        if (s == null || !Confirm(this, "استعادة الإصدار السابق من " + s.Name + "؟")) return;
        Run(async () =>
        {
            if (s.Name == "YARA-X" && monitor.Rules.HasBackup) await Task.Run(monitor.Rules.Revert);
            else if (s.Name == "YARA-X") await Task.Run(() => monitor.Rules.Update(null));
            else await Task.Run(() => monitor.Intel.Undo(s.Name));
            await ShowSources();
        });
    }

    void SaveDaily() => Run(() =>
    {
        monitor.Updates.Configure(feedKey.Text.Trim(), daily.Checked);
        feedKey.Clear();
        MessageBox.Show(this, daily.Checked ? "سيُراجع التطبيق تحديثات المصادر المفعّلة يوميًا عند التشغيل." : "عُطلت التحديثات اليومية وحُذف المفتاح المحفوظ.");
        return Task.CompletedTask;
    });

    void FetchSources()
    {
        if (!Confirm(this, "تنزيل المؤشرات الحديثة من مصادر abuse.ch المفعّلة وتحديث ClamAV إذا كان مفعّلًا؟ لا تُرسَل ملفات الجهاز.")) return;
        Run(async () =>
        {
            var text = await monitor.Updates.Update(feedKey.Text.Trim(), true, closing.Token);
            if (!IsDisposed) MessageBox.Show(this, text, "نتائج التحديث");
            await ShowSources();
        });
    }
}
