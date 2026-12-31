using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace WormKiller
{
    internal sealed class MaintenanceForm : Form
    {
        private readonly CheckedListBox files = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true, HorizontalScrollbar = true };
        private readonly Label status = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };
        private readonly Button preview = new Button { Text = "عرض الملفات", AutoSize = true };
        private readonly Button remove = new Button { Text = "حذف المحدد…", AutoSize = true };

        internal MaintenanceForm()
        {
            Text = "أدوات الصيانة — XwormKiller";
            RightToLeft = RightToLeft.Yes;
            RightToLeftLayout = true;
            Font = new Font("Segoe UI", 10);
            StartPosition = FormStartPosition.CenterParent;
            Size = new Size(980, 550);
            MinimumSize = new Size(830, 460);
            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), RowCount = 5, ColumnCount = 1 };
            foreach (int h in new[] { 52, 48 }) layout.RowStyles.Add(new RowStyle(SizeType.Absolute, h));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
            layout.Controls.Add(new Label { Text = "راجع المسارات ثم حدّد ما تريد حذفه. تُعرض ملفات مؤقتة وملفات Prefetch ذات أسماء تطابق مرشّح التنظيف؛ تطابق الاسم وحده لا يعني وجود إصابة.", Dock = DockStyle.Fill }, 0, 0);
            var actions = new FlowLayoutPanel { Dock = DockStyle.Fill };
            var recycle = new Button { Text = "مراجعة سلة المحذوفات…", AutoSize = true };
            actions.Controls.AddRange(new Control[] { preview, remove, recycle });
            layout.Controls.Add(actions, 0, 1);
            layout.Controls.Add(files, 0, 2);
            remove.Enabled = false;
            preview.Click += async (_, _) => await Preview();
            files.ItemCheck += (_, _) => BeginInvoke(new Action(() => remove.Enabled = files.CheckedItems.Count > 0));
            remove.Click += (_, _) => DeleteSelection();
            recycle.Click += (_, _) => ShowRecycleBin();
            var network = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
            var inspect = new Button { Text = "عرض المنافذ المحلية", AutoSize = true };
            inspect.Click += (_, _) => ShowListeners();
            network.Controls.Add(inspect);
            network.Controls.Add(new PortControls());
            layout.Controls.Add(network, 0, 3);
            layout.Controls.Add(status, 0, 4);
            status.Text = "اختر عرض الملفات للمعاينة. لا يبدأ التنظيف عند الفحص.";
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            files.BackColor = Theme.Panel;
            files.ForeColor = Theme.Text;
            status.ForeColor = Theme.Muted;
            foreach (var button in new[] { preview, remove, recycle, inspect })
            {
                button.FlatStyle = FlatStyle.Flat;
                button.FlatAppearance.BorderColor = Theme.Border;
                button.BackColor = Theme.Card;
                button.ForeColor = Theme.Text;
            }
            HandleCreated += (_, _) => DarkMode.DarkTitleBar(this);
            Controls.Add(layout);
        }

        private async Task Preview()
        {
            preview.Enabled = false;
            remove.Enabled = false;
            files.Items.Clear();
            status.Text = "جارٍ إعداد المعاينة…";
            try
            {
                var candidates = await Task.Run(CleanupPreview.List);
                if (IsDisposed) return;
                files.Items.AddRange(candidates.Cast<object>().ToArray());
                status.Text = $"عُرض {candidates.Count} ملفًا. الحد الأقصى للمعاينة 1000 ملف.";
            }
            catch (Exception e) { if (!IsDisposed) status.Text = e.Message; }
            finally { if (!IsDisposed) preview.Enabled = true; }
        }

        private void DeleteSelection()
        {
            var selected = files.CheckedItems.Cast<CleanupPreview>().ToArray();
            if (selected.Length == 0 || MessageBox.Show(this,
                $"سيُحذف {selected.Length} من الملفات المعروضة والمحددة نهائيًا. هل تريد المتابعة؟",
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            int deleted = 0;
            foreach (var item in selected)
            {
                if (item.DeleteIfUnchanged()) { files.Items.Remove(item); deleted++; }
            }
            remove.Enabled = files.CheckedItems.Count > 0;
            status.Text = $"حُذف {deleted} ملفًا؛ تُرك {selected.Length - deleted} بسبب تغيّر الملف أو تعذّر حذفه.";
        }

        private void ShowRecycleBin()
        {
            try { Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "shell:RecycleBinFolder") { UseShellExecute = false }); }
            catch (Exception e) { status.Text = e.Message; }
        }

        private void ShowListeners()
        {
            try
            {
                var listening = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                    .Select(e => e.Port).Distinct().OrderBy(p => p).ToArray();
                MessageBox.Show(this, listening.Length == 0 ? "لا توجد منافذ TCP تستمع حاليًا." :
                    "منافذ TCP المحلية: " + string.Join("، ", listening) + "\nقد تستخدمها تطبيقات سليمة.", Text);
            }
            catch (Exception e) { status.Text = e.Message; }
        }

    }
}
