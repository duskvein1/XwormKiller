using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using static WormKiller.ControlsFactory;

namespace WormKiller;

internal sealed class UltraForm : Form
{
    readonly ProtectionMonitor monitor;
    readonly CheckedListBox drives = new() { Height = 82, Width = 165, CheckOnClick = true, BackColor = Theme.Panel, ForeColor = Theme.Text };
    readonly ComboBox cpu = new() { Width = 85, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly CheckBox cache = new() { AutoSize = true, Text = "إعادة استخدام بصمات الملفات غير المتغيرة" };
    readonly Label phase = Note("اختر الأقراص. يشمل الفحص ملفات النظام والمجلدات المخفية.");
    readonly Label stats = Note("");
    readonly ProgressBar progress = new() { Dock = DockStyle.Fill, Maximum = 1000 };
    readonly ListView list = new DarkListView { Dock = DockStyle.Fill, View = View.Details, MultiSelect = false, FullRowSelect = true,
        HideSelection = false, RightToLeftLayout = true, ForeColor = Theme.Text, BackColor = Theme.Panel };
    readonly Button start, resume, pause, stop, offline, reports;
    readonly System.Windows.Forms.Timer timer = new() { Interval = 500 };
    UltraScan scan;
    bool running;
    string pending;

    internal UltraForm(ProtectionMonitor monitor)
    {
        this.monitor = monitor;
        Text = "الفحص العميق • XwormKiller";
        Font = Theme.Ui(10);
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;
        BackColor = Theme.Bg;
        ForeColor = Theme.Text;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(1030, 630);
        MinimumSize = new Size(880, 540);
        AutoScaleMode = AutoScaleMode.Dpi;
        using var journal = new ScanJournal(monitor.Intel);
        pending = journal.Pending;
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType is DriveType.Fixed or DriveType.Removable && drive.IsReady)
                    drives.Items.Add(drive.Name, pending == null ? drive.DriveType == DriveType.Fixed : pending.Split('|').Contains(drive.Name));
            }
            catch (IOException) { }
        }
        cpu.Items.AddRange(new object[] { "25%", "50%", "75%", "100%" });
        cpu.SelectedIndex = 1;
        if (pending != null) phase.Text = "يوجد فحص محفوظ. اختر استئناف لإكماله على نفس الأقراص.";
        phase.ForeColor = Theme.Accent;
        start = Button("بدء فحص عميق", () => Begin(false), true);
        resume = Button("استئناف المحفوظ", () => Begin(true));
        pause = Button("إيقاف مؤقت", TogglePause);
        stop = Button("حفظ وإيقاف", () => { scan?.Stop(); stop.Enabled = false; pause.Enabled = false; });
        offline = Button("Defender Offline…", Offline);
        reports = Button("مجلد التقارير", () =>
        {
            try
            {
                var folder = Path.Combine(monitor.Folder, "reviews");
                Directory.CreateDirectory(folder);
                Process.Start(new ProcessStartInfo(folder) { UseShellExecute = true });
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message); }
        });
        list.Columns.Add("الحالة", 120);
        list.Columns.Add("العنصر", 430);
        list.Columns.Add("الدليل أو سبب عدم اكتمال الفحص", 460);
        list.DoubleClick += (_, _) => Details();
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), ColumnCount = 1, RowCount = 8 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        void Line(Control c, SizeType type = SizeType.AutoSize, int value = 0)
        {
            layout.RowStyles.Add(new RowStyle(type, value));
            layout.Controls.Add(c, 0, layout.RowStyles.Count - 1);
        }
        FlowLayoutPanel Group(params Control[] children)
        {
            var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
            row.Controls.AddRange(children);
            return row;
        }
        Line(Group(drives, Note("جهد المعالج التقريبي"), cpu, cache));
        Line(Group(start, resume, pause, stop, offline, reports));
        Line(phase);
        Line(progress, SizeType.Absolute, 23);
        Line(stats);
        Line(Note("للقراءة فقط • انقر مرتين على نتيجة للأدلة. يعرض الجدول أول 200 عنصر غير مكتمل، ويشمل التقرير بقية العناصر."));
        Line(list, SizeType.Percent, 100);
        Line(Group(Button("تفاصيل النتيجة", Details), Note("فحص Defender دون اتصال إجراء مستقل قد يعيد تشغيل الجهاز.")));
        Controls.Add(layout);
        HandleCreated += (_, _) => DarkMode.DarkTitleBar(this);
        timer.Tick += (_, _) => Draw();
        FormClosing += (_, e) =>
        {
            if (!running) return;
            if (e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                if (!Confirm(this, "حفظ التقدم وإيقاف الفحص قبل الإغلاق؟")) return;
            }
            scan?.Stop();
        };
        Disposed += (_, _) => { timer.Dispose(); if (!running) scan?.Dispose(); };
        ControlsFor(false);
    }

    void ControlsFor(bool active)
    {
        running = active;
        start.Enabled = offline.Enabled = drives.Enabled = cpu.Enabled = cache.Enabled = !active;
        resume.Enabled = !active && pending != null;
        pause.Enabled = stop.Enabled = active;
        pause.Text = "إيقاف مؤقت";
    }

    void TogglePause()
    {
        scan.Pause(!scan.Paused);
        pause.Text = scan.Paused ? "متابعة" : "إيقاف مؤقت";
    }

    async void Begin(bool restore)
    {
        var roots = drives.CheckedItems.Cast<string>().ToArray();
        if (roots.Length == 0) { MessageBox.Show(this, "حدّد قرصًا واحدًا على الأقل."); return; }
        if (!restore && pending != null && !Confirm(this, "بدء فحص جديد يستبدل نقطة الاستئناف المحفوظة، هل تتابع؟")) return;
        try
        {
            scan?.Dispose();
            scan = new UltraScan(monitor, (cpu.SelectedIndex + 1) * 25, cache.Checked);
            ControlsFor(true);
            list.Items.Clear();
            timer.Start();
            await Task.Run(() => scan.Run(roots, restore, true));
            if (IsDisposed) return;
            Draw(true);
        }
        catch (Exception e) { if (!IsDisposed) phase.Text = "لم يكتمل الفحص • " + e.GetBaseException().Message; }
        finally
        {
            if (!IsDisposed)
            {
                timer.Stop();
                try { using var journal = new ScanJournal(monitor.Intel); pending = journal.Pending; }
                catch (Exception e) { phase.Text = e.Message; }
                ControlsFor(false);
            }
        }
    }

    void Draw(bool final = false)
    {
        var s = scan;
        phase.Text = s.Paused ? "متوقف مؤقتًا" : s.Phase;
        long done = s.Visited, total = s.Total;
        double rate = (done - s.Restored) / Math.Max(0.01, s.Seconds);
        double seconds = rate > 0 ? Math.Max(0, total - done) / rate : 0;
        string eta = !final && rate > 0 ? TimeSpan.FromSeconds(Math.Min(8640000, seconds)).ToString("g").Split('.')[0] : "—";
        progress.Value = total < 1 ? 0 : (int)Math.Min(1000, done * 1000 / total);
        stats.Text = $"ملفات {done:N0} / {total:N0} • {rate:N1} ملف/ث • المتبقي التقريبي {eta} • مراجعة {s.Hits} • نقص {s.Partial} • أرشيف {s.Entries} • مخزّن {s.Cached} • مستأنف {s.Restored}";
        list.BeginUpdate();
        try
        {
            int limit = final ? int.MaxValue : 150;
            while (limit-- > 0 && s.Rows.TryDequeue(out var row))
                list.Items.Add(new ListViewItem(new[] { row.State, row.Target, row.Reasons.Concat(row.Limits).FirstOrDefault() ?? "" })
                { Tag = row, ForeColor = row.Reasons.Length > 0 ? Theme.Warn : Theme.Muted });
        }
        finally { list.EndUpdate(); }
    }

    void Details()
    {
        if (list.SelectedItems.Count != 1) return;
        var row = (ReviewRow)list.SelectedItems[0].Tag;
        var b = new StringBuilder();
        b.AppendLine(row.Target).AppendLine(row.Hash).AppendLine(row.Signature).AppendLine(row.Verification)
            .AppendLine(string.Join(" • ", row.Providers)).AppendLine();
        foreach (var line in row.Reasons.Concat(row.Limits)) b.AppendLine("• " + line);
        b.AppendLine().AppendLine(row.Recommendation);
        using var dialog = new Form { Text = row.State, Size = new Size(760, 530), StartPosition = FormStartPosition.CenterParent };
        dialog.Controls.Add(new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, Font = Font,
            DetectUrls = false, RightToLeft = RightToLeft.Yes, ForeColor = Theme.Text, BackColor = Theme.Panel, Text = b.ToString() });
        if (row.Hash?.Length == 64)
        {
            var key = new TextBox { PlaceholderText = "VirusTotal API key", MaxLength = 128,
                UseSystemPasswordChar = true, Width = 240, RightToLeft = RightToLeft.No };
            using var cancel = new CancellationTokenSource();
            var lookup = Button("فحص البصمة عبر VirusTotal…", () => { });
            lookup.Click += async (_, _) =>
            {
                try
                {
                    if (!monitor.Intel.Enabled("VirusTotal")) throw new InvalidOperationException("VirusTotal معطّل في المصادر.");
                    if (string.IsNullOrWhiteSpace(key.Text)) throw new ArgumentException("أدخل مفتاح VirusTotal.");
                    if (!Confirm(dialog, "إرسال البصمة المسجلة والمفتاح فقط إلى VirusTotal؟ لن يُرفع الملف.\n" + row.Hash)) return;
                    lookup.Enabled = false;
                    string result = await Reputation.Lookup(row.Hash, key.Text.Trim(), cancel.Token);
                    if (!dialog.IsDisposed) MessageBox.Show(dialog, result, "VirusTotal");
                }
                catch (Exception error) { if (!dialog.IsDisposed && !cancel.IsCancellationRequested) MessageBox.Show(dialog, error.Message); }
                finally { if (!dialog.IsDisposed) lookup.Enabled = true; }
            };
            var actions = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Bottom, RightToLeft = RightToLeft.Yes };
            actions.Controls.AddRange(new Control[] { key, lookup });
            dialog.Controls.Add(actions);
            dialog.ShowDialog(this);
            cancel.Cancel();
        }
        else dialog.ShowDialog(this);
    }

    void Offline()
    {
        if (!Confirm(this, "سيطلب Microsoft Defender إعادة تشغيل الجهاز فورًا للفحص خارج Windows وقد يعالج تهديدات. احفظ عملك وتأكد من توفر مفتاح استرداد BitLocker إن كان مفعّلًا. هل تتابع؟")) return;
        try { WindowsReview.Offline(); }
        catch (Exception ex) { MessageBox.Show(this, "تأكد من توفر Defender وWinRE. " + ex.Message); }
    }
}
