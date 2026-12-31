using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using static WormKiller.ControlsFactory;

namespace WormKiller;

internal sealed partial class ProtectionForm : Form
{
    readonly ProtectionMonitor monitor;
    readonly GuardSettings settings;
    readonly TabControl pages = new() { Dock = DockStyle.Fill, Multiline = true, Padding = new Point(10, 7), RightToLeftLayout = true };
    readonly Label status = Note("");
    readonly Label comparison = Note("");
    readonly ListView network = Grid(("البرنامج", 150), ("PID", 70), ("الوجهة", 200), ("منفذ بعيد", 90),
        ("محلي", 80), ("سبب المراجعة", 340), ("المسار", 420));
    readonly ListView rules = Grid(("النوع", 120), ("الاتجاه", 155), ("الهدف", 425), ("ينتهي", 175));
    readonly ListView journal = Grid(("الوقت", 165), ("النشاط", 175), ("العنصر", 330), ("التفاصيل", 520));
    readonly ListView differences = Grid(("التغيّر", 150), ("العنصر", 415), ("الأسباب", 530));
    readonly ListView devices = Grid(("المصدر", 120), ("آخر حالة مسجلة", 175), ("الوقت", 170), ("التطبيق", 510));
    readonly TreeView processes = new()
    {
        Dock = DockStyle.Fill, BackColor = Theme.Panel, ForeColor = Theme.Text, LineColor = Theme.Border,
        BorderStyle = BorderStyle.None, ShowNodeToolTips = true, HideSelection = false,
        RightToLeft = RightToLeft.No, ItemHeight = 26
    };
    readonly PortControls ports = new();
    readonly TextBox apiKey = new() { Width = 310, UseSystemPasswordChar = true, RightToLeft = RightToLeft.No,
        BackColor = Theme.Panel, ForeColor = Theme.Text, MaxLength = 128, Margin = new Padding(4, 8, 4, 3) };
    readonly TextBox result = new()
    {
        Dock = DockStyle.Fill, ReadOnly = true, Multiline = true, BackColor = Theme.Panel,
        ForeColor = Theme.Text, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None
    };
    readonly System.Windows.Forms.Timer timer = new() { Interval = 1500 };
    readonly CancellationTokenSource closing = new();
    Connection[] displayed;
    DeviceUse[] lastDevices;
    Activity lastEvent;
    bool busy, treeEmpty;
    string selectedFile = "";

    internal ProtectionForm(ProtectionMonitor monitor, GuardSettings settings)
    {
        this.monitor = monitor;
        this.settings = settings;
        Text = "مركز الحماية • XwormKiller";
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = Theme.Ui(10);
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(1040, 625);
        MinimumSize = new Size(870, 510);
        BackColor = Theme.Bg;
        ForeColor = Theme.Text;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Padding = new Padding(14) };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        status.MaximumSize = new Size(610, 0);
        comparison.MaximumSize = new Size(790, 0);
        var title = Note("مركز الحماية");
        title.ForeColor = Theme.Accent;
        title.Font = Theme.Ui(13, true);
        root.Controls.Add(Row(title, status, Button("تحديث", RefreshNow)), 0, 0);
        root.Controls.Add(pages, 0, 1);
        Controls.Add(root);

        Page("السيرفرات", network,
            Row(Button("حظر IP…", () => PickPeer(true), true), Button("سجل واتصالات التطبيقات", PastServers), Button("معلومات IP…", Geo), Button("حظر البرنامج…", BlockApplication),
                Button("حظر منفذ الوجهة…", PreparePort)),
            Note("اختر وجهة محلية أو عامة ثم قرر الحظر. انقر مرتين للتفاصيل. قد تفوت الاتصالات القصيرة."));
        Page("الحظر", rules, ports,
            AddressRow(),
            Row(Button("تحديث القواعد", ReadRules), Button("رفع الحظر المحدد…", Unblock),
                Note("أدخل نطاقًا مثل 8000-8010. يُرفع المؤقت خلال دقيقة أثناء تشغيل الخدمة أو التطبيق.")));
        ports.Changed += ReadRules;
        var usb = new CheckBox { Text = "فحص USB مع الحماية الفورية", AutoSize = true, Checked = settings.ScanUsb,
            Padding = new Padding(3, 7, 3, 3) };
        usb.CheckedChanged += (_, _) =>
        {
            settings.ScanUsb = usb.Checked;
            settings.Save();
            monitor.Configure(settings.Realtime, settings.ScanUsb);
            RefreshNow();
        };
        Page("سجل النشاط", journal, Row(usb, Note("آخر 500 حدث، تشمل Defender وتغييرات النظام وفحص الأقراص القابلة للإزالة.")),
            Note("العناصر الملوّنة تحتاج مراجعة. انقر مرتين لقراءة التفاصيل."));
        Page("الكاميرا والمايك", devices,
            Note("بيانات الاستخدام المتاحة من Windows للحساب الحالي. قد تتأخر أو تنقص، ولا تعني أن التطبيق يتجسس."),
            Note("لا يلتقط البرنامج صورًا أو صوتًا. تظهر مشاكل قراءة السجل في «سجل النشاط»."));
        Page("شجرة العمليات", processes, Row(Button("تحديث الشجرة", RefreshNow),
            Button("توسيع الكل", () => processes.ExpandAll()), Button("طي الكل", () => processes.CollapseAll())),
            Note("لقطة من العمليات الحالية مع المعرّفات. مرّر المؤشر لعرض المسار."));
        Page("المقارنة", differences, comparison,
            Row(Button("فحص كامل بعد التنظيف", () => DialogResult = DialogResult.Retry, true),
                Note("راجع «بعد التنظيف» في السجل. اختفاء المؤشر وحده لا يثبت سلامة الجهاز.")));
        Page("فحص ملف", result,
            Row(Button("اختيار ملف…", SelectFile, true), Button("فحص محلي", ScanRule),
                Button("تحديث القواعد…", Import), Button("استعادة المدمجة…", ResetRules)),
            Row(Note("مفتاح VirusTotal"), apiKey, Button("فحص السمعة…", Lookup)),
            Note("المفتاح لهذه الجلسة فقط. يُرسل طلب البصمة بعد موافقتك. لا يُرفع الملف."));

        BuildSources();
        AddContinuousPage();
        pages.SelectedIndexChanged += (_, _) =>
        {
            if (pages.SelectedIndex == 1) ReadRules();
            if (pages.SelectedIndex == 4) RenderTree();
            if (pages.SelectedIndex == 5) RenderChanges();
            if (pages.SelectedIndex == 6 && result.TextLength == 0)
                Run(async () => { await Task.Run(monitor.Rules.Load); ShowResult(monitor.Rules.Status); });
        };
        Shown += (_, _) => { DrawData(); RefreshNow(); timer.Start(); };
        HandleCreated += (_, _) => DarkMode.DarkTitleBar(this);
        timer.Tick += (_, _) => DrawData();
        Disposed += (_, _) => { timer.Dispose(); closing.Cancel(); closing.Dispose(); };
    }

    static FlowLayoutPanel Row(params Control[] children)
    {
        var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Margin = Padding.Empty };
        row.Controls.AddRange(children);
        return row;
    }

    void Page(string title, Control content, params Control[] above)
    {
        var page = new TabPage(title) { BackColor = Theme.Bg, ForeColor = Theme.Text, Padding = new Padding(8) };
        var box = new TableLayoutPanel { ColumnCount = 1, RowCount = above.Length + 1, Dock = DockStyle.Fill };
        box.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var control in above)
        {
            box.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            box.Controls.Add(control, 0, box.RowStyles.Count - 1);
        }
        box.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        box.Controls.Add(content, 0, above.Length);
        page.Controls.Add(box);
        pages.TabPages.Add(page);
    }

    static ListView Grid(params (string Label, int Width)[] columns)
    {
        var grid = new DarkListView { Dock = DockStyle.Fill, FullRowSelect = true, MultiSelect = false,
            View = View.Details, HideSelection = false, BackColor = Theme.Panel, ForeColor = Theme.Text,
            RightToLeftLayout = true, HeaderStyle = ColumnHeaderStyle.Nonclickable, BorderStyle = BorderStyle.None };
        foreach (var column in columns) grid.Columns.Add(column.Label, column.Width);
        grid.DoubleClick += (_, _) =>
        {
            if (grid.SelectedItems.Count == 0) return;
            var row = grid.SelectedItems[0];
            string details = string.Join("\n\n", Enumerable.Range(0, columns.Length)
                .Select(i => columns[i].Label + " • " + row.SubItems[i].Text));
            MessageBox.Show(grid, details, "التفاصيل", MessageBoxButtons.OK, MessageBoxIcon.Information,
                MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
        };
        return grid;
    }

    static void Fill(ListView list, IEnumerable<ListViewItem> items)
    {
        string key = list.SelectedItems.Count == 0 ? null : list.SelectedItems[0].Name;
        int top = list.TopItem?.Index ?? 0;
        list.BeginUpdate();
        try
        {
            list.Items.Clear();
            list.Items.AddRange(items.ToArray());
            if (!string.IsNullOrEmpty(key) && list.Items.ContainsKey(key)) list.Items[key].Selected = true;
        }
        finally { list.EndUpdate(); }
        if (list.Items.Count > top && top > 0) list.TopItem = list.Items[top];
    }

    void DrawData()
    {
        status.Text = monitor.Status;
        if (!string.IsNullOrEmpty(monitor.History.Error)) status.Text += " • تعذّر حفظ أو قراءة السجل";
        if (pages.SelectedIndex == 4 && treeEmpty && monitor.Processes.Length > 0) RenderTree();
        var snapshot = monitor.Connections;
        if (displayed != snapshot)
        {
            displayed = snapshot;
            Fill(network, snapshot.Select(c => new ListViewItem(new[] { c.Name, c.Tcp.Pid.ToString(),
                c.Tcp.RemoteAddress, c.Tcp.RemotePort.ToString(), c.Tcp.LocalPort.ToString(), c.Reason, c.Path })
            {
                Name = c.Identity + "|" + c.Tcp.LocalPort, Tag = c, ForeColor = c.Reason == "" ? Theme.Text : Theme.Warn
            }));
        }
        if (lastDevices != monitor.Devices)
        {
            lastDevices = monitor.Devices;
            Fill(devices, lastDevices.Select(x => new ListViewItem(new[] { x.Device,
                x.Active ? "بدء بلا انتهاء مسجّل" : "انتهى الاستخدام", x.Last.ToString("g"), x.App })
                { ForeColor = x.Active ? Theme.Accent : Theme.Text }));
        }
        var events = monitor.History.Events;
        if (!ReferenceEquals(lastEvent, events.FirstOrDefault()) || journal.Items.Count != events.Length)
        {
            lastEvent = events.FirstOrDefault();
            Fill(journal, events.Select(x => new ListViewItem(new[] { x.At.ToString("G"), x.Category,
                x.Target, x.Detail }) { ForeColor = x.Warning ? Theme.Warn : Theme.Text }));
        }
    }

    void RenderTree()
    {
        processes.BeginUpdate();
        try
        {
            processes.Nodes.Clear();
            var all = monitor.Processes;
            var nodes = all.ToDictionary(x => x.Pid, x => new TreeNode($"{x.Name}   ·   PID {x.Pid}") { ToolTipText = x.ExecutablePath });
            var parents = all.ToDictionary(x => x.Pid, x => x.ParentPid);
            foreach (var p in all.OrderBy(x => x.Name))
            {
                var chain = new HashSet<int> { p.Pid };
                int id = p.ParentPid;
                while (parents.ContainsKey(id) && chain.Add(id) && chain.Count < 100) id = parents[id];
                if (!parents.ContainsKey(id) && nodes.TryGetValue(p.ParentPid, out var parent))
                    parent.Nodes.Add(nodes[p.Pid]);
                else processes.Nodes.Add(nodes[p.Pid]);
            }
            treeEmpty = nodes.Count == 0;
            if (treeEmpty) processes.Nodes.Add("بيانات العمليات غير متاحة. جرّب التحديث.");
        }
        finally { processes.EndUpdate(); }
    }

    void RenderChanges()
    {
        comparison.Text = monitor.History.Summary;
        Fill(differences, monitor.History.Changes.Select(x =>
            new ListViewItem(new[] { x.State, x.Item.Target, x.Item.Reason })
            { ForeColor = x.State == "جديد" ? Theme.Warn : Theme.Text }));
    }

    void RefreshNow() => Run(async () =>
    {
        await monitor.Refresh();
        if (IsDisposed) return;
        DrawData();
        if (pages.SelectedIndex == 4) RenderTree();
        if (pages.SelectedIndex == 5) RenderChanges();
    });

    async void Run(Func<Task> work)
    {
        if (busy) { status.Text = "انتظر اكتمال الطلب الحالي ثم أعد المحاولة."; return; }
        busy = true;
        UseWaitCursor = true;
        try { await work(); }
        catch (Exception e) { if (!IsDisposed) MessageBox.Show(this, e.Message, "تعذّر إكمال الطلب"); }
        finally { busy = false; if (!IsDisposed) UseWaitCursor = false; }
    }

    Connection Selected()
    {
        if (network.SelectedItems.Count != 0) return (Connection)network.SelectedItems[0].Tag;
        MessageBox.Show(this, "حدّد اتصالًا من الجدول أولًا.");
        return null;
    }

    void Geo()
    {
        var c = Selected();
        if (c != null && !Detection.PublicAddress(c.Tcp.RemoteAddress))
        { MessageBox.Show(this, "لا يمكن مشاركة عنوان خاص أو محجوز."); return; }
        if (c == null || !Confirm(this, $"إرسال عنوان الوجهة {c.Tcp.RemoteAddress} إلى ipwho.is للحصول على الموقع التقريبي؟")) return;
        Run(async () =>
        {
            var text = await Reputation.Location(c.Tcp.RemoteAddress, closing.Token);
            if (!IsDisposed) MessageBox.Show(this, text, c.Tcp.RemoteAddress);
        });
    }

    void PreparePort()
    {
        var c = Selected();
        if (c == null) return;
        pages.SelectedIndex = 1;
        ports.SetRemote(c.Tcp.RemotePort);
    }

    void ReadRules()
    {
        try
        {
            Fill(rules, Firewall.ListOwned().Select(r => new ListViewItem(new[] {
                r.Kind,
                r.Direction == Direction.In ? "وارد محلي" : "صادر", r.Target, r.Until == 0 ? "دائم" : DateTimeOffset.FromUnixTimeSeconds(r.Until).ToLocalTime().ToString("g") }) { Tag = r })
                .Concat(Firewall.ListDomains().Select(host =>
                    new ListViewItem(new[] { "DNS", "صادر", host, "دائم" }) { Tag = host })));
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "تعذّرت قراءة قواعد Windows"); }
    }

    void Unblock()
    {
        if (rules.SelectedItems.Count == 0) { MessageBox.Show(this, "حدد قاعدة أولًا."); return; }
        if (rules.SelectedItems[0].Tag is string domain)
        {
            address.Text = domain;
            Domain(false);
            return;
        }
        var item = (BlockRule)rules.SelectedItems[0].Tag;
        if (!Confirm(this, "إزالة قاعدة الحظر المحددة؟\n" + (item.Application ?? item.Name))) return;
        try { Firewall.Change(new[] { item }, false); ReadRules(); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "تعذر رفع الحظر"); }
    }

    void BlockApplication()
    {
        var row = Selected();
        if (row == null) return;
        try
        {
            var rule = BlockRule.ForApplication(row.Path).Timed(ports.Expiry);
            string warning = row.Path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\",
                StringComparison.OrdinalIgnoreCase) ? "قد تتوقف خدمات Windows التي تستخدم هذا البرنامج.\n" : "";
            if (!Confirm(this, warning + $"حظر كل الاتصالات الصادرة لهذا البرنامج عبر جدار حماية Windows؟ • {ports.Duration.Text}\n{row.Path}\nيمكن التراجع من تبويب الحظر.")) return;
            using var process = Process.GetProcessById(row.Tcp.Pid);
            if (!string.Equals(ThreatAnalyzer.ProcessPath(process), row.Path, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("تغيّرت العملية. حدّث القائمة.");
            Firewall.Change(new[] { rule }, true);
            pages.SelectedIndex = 1;
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "تعذّر حظر البرنامج"); }
    }

    void ShowResult(string message)
    {
        if (IsDisposed) return;
        result.Text = (selectedFile.Length > 0 ? selectedFile + "\r\n\r\n" : "") + message.ReplaceLineEndings("\r\n");
    }

    void SelectFile()
    {
        if (busy) return;
        using var dialog = new OpenFileDialog { CheckFileExists = true };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        selectedFile = dialog.FileName;
        ShowResult("اختر الفحص المحلي أو الاستعلام عن السمعة بالبصمة.");
    }

    bool HasFile()
    {
        if (selectedFile != "") return true;
        SelectFile();
        return selectedFile != "";
    }

    void ScanRule()
    {
        if (!HasFile()) return;
        Run(async () =>
        {
            string summary = await Task.Run(async () =>
            {
                string hash = Program.Sha256OfFile(selectedFile);
                if (hash.Length != 64) throw new IOException("تعذّرت قراءة الملف.");
                var matches = monitor.Intel.Match(IntelStore.Parse(hash));
                string text = $"SHA256\n{hash}\n";
                text += matches.Any() ? "مطابقات البصمة • " + string.Join("، ", matches) : "لا توجد مطابقة في البصمات المحلية المفعّلة.";
                if (matches.Contains("NSRL")) text += "\nNSRL مرجع للبرامج المعروفة، ولا يضمن السلامة.";
                if (monitor.Intel.Enabled("YARA-X"))
                {
                    try
                    {
                        var rules = monitor.Rules.Scan(selectedFile);
                        text += "\n" + monitor.Rules.Status + "\n" + (rules.Length == 0 ? "لم تتطابق قواعد YARA." :
                            string.Join("\n", rules.Select(RuleEngine.Explain)));
                    }
                    catch (Exception e) { text += "\nلم يكتمل YARA • " + e.Message; }
                }
                if (monitor.Intel.Enabled("ClamAV"))
                {
                    try
                    {
                        var result = await ClamEngine.Invoke(selectedFile, closing.Token);
                        text += "\n" + (result.Length == 0 ? "لم يرصد ClamAV تطابقًا." : result);
                    }
                    catch (Exception e) { text += "\nلم يكتمل ClamAV • " + e.Message; }
                }
                return text;
            });
            ShowResult(summary);
        });
    }

    void Import()
    {
        using var open = new OpenFileDialog { Filter = "YARA (*.yar;*.yara)|*.yar;*.yara", CheckFileExists = true };
        if (open.ShowDialog(this) != DialogResult.OK) return;
        string file = open.FileName;
        Run(async () =>
        {
            byte[] bytes = await Task.Run(() => RuleEngine.ReadSource(file));
            if (IsDisposed || !Confirm(this, "تحديث القواعد الإضافية من هذا المصدر الموثوق؟ تحقّق من بصمته أولًا.\n" +
                file + "\nSHA256\n" + RuleEngine.Digest(bytes))) return;
            await Task.Run(() => monitor.Rules.Update(bytes));
            monitor.Intel.Stamp("YARA-X");
            ShowResult(monitor.Rules.Status);
        });
    }

    void ResetRules()
    {
        if (!Confirm(this, "إزالة القواعد الإضافية والعودة إلى المدمجة؟")) return;
        Run(async () => { await Task.Run(() => monitor.Rules.Update(null)); ShowResult(monitor.Rules.Status); });
    }

    void Lookup()
    {
        if (!HasFile()) return;
        Run(async () =>
        {
            if (!monitor.Intel.Enabled("VirusTotal")) throw new InvalidOperationException("VirusTotal معطّل في المصادر.");
            string hash = await Task.Run(() => Program.Sha256OfFile(selectedFile));
            if (IsDisposed) return;
            if (hash.Length != 64) throw new IOException("تعذّر حساب بصمة الملف.");
            ShowResult("SHA256\n" + hash);
            if (string.IsNullOrWhiteSpace(apiKey.Text)) throw new ArgumentException("أدخل مفتاح VirusTotal لفحص السمعة.");
            if (!Confirm(this, $"إرسال بصمة الملف ومفتاح API إلى VirusTotal دون رفع محتواه؟\n{hash}")) return;
            string summary = await Reputation.Lookup(hash, apiKey.Text.Trim(), closing.Token);
            ShowResult("SHA256\n" + hash + "\n\n" + summary);
        });
    }
}
