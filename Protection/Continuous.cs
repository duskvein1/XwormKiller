using Microsoft.Win32;
using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Xml.Linq;
using System.Windows.Forms;
using static WormKiller.ControlsFactory;

namespace WormKiller;

internal static class Continuous
{
    internal static string Destination => Program.CanRegisterElevatedLaunch(out _) ? Environment.ProcessPath :
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "XwormKiller", Program.AppVersion, "XwormKiller.exe");

    // Do not register a privileged executable in a broadly writable installation directory.
    internal static bool SharedWriteAccess(FileSystemInfo entry)
    {
        FileSystemSecurity security = entry is DirectoryInfo directory
            ? directory.GetAccessControl() : ((FileInfo)entry).GetAccessControl();
        const FileSystemRights changes = FileSystemRights.Write | FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) || (rule.FileSystemRights & changes) == 0) continue;
            string sid = rule.IdentityReference.Value;
            if (sid is "S-1-1-0" or "S-1-5-11" or "S-1-5-4" or "S-1-5-32-545" or "S-1-5-32-546" ||
                sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && sid.EndsWith("-513", StringComparison.Ordinal)) return true;
        }
        return false;
    }

    static string InstalledImage()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceHost.ServiceName);
        return (key?.GetValue("ImagePath") as string)?.Trim() ?? "";
    }

    static bool OwnService(string path) => string.Equals(InstalledImage(), "\"" + path + "\" --service", StringComparison.OrdinalIgnoreCase);

    static bool OwnTask(string path, bool requireEnabled)
    {
        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
        scheduler.Connect();
        dynamic job = scheduler.GetFolder("\\").GetTask(Program.ScheduledTaskName);
        var xml = XDocument.Parse((string)job.Xml);
        var ns = xml.Root.Name.Namespace;
        var actions = xml.Root.Element(ns + "Actions")?.Elements().ToArray();
        if (actions?.Length != 1 || actions[0].Name != ns + "Exec") return false;
        if (requireEnabled && (!(bool)job.Enabled ||
            xml.Root.Element(ns + "Triggers")?.Elements(ns + "LogonTrigger")
                .Any(x => (string)x.Element(ns + "Enabled") != "false") != true)) return false;
        return string.Equals(path, (string)actions[0].Element(ns + "Command"), StringComparison.OrdinalIgnoreCase) &&
            string.Equals("--tray", (string)actions[0].Element(ns + "Arguments"), StringComparison.OrdinalIgnoreCase);
    }

    [System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("SingleFile","IL3000", Justification="Assembly.Location is intentionally empty for the standalone bundle.")]
    static void EnsureCopy(string path)
    {
        if (string.Equals(Environment.ProcessPath, path, StringComparison.OrdinalIgnoreCase)) return;
        if (Path.GetFileName(Environment.ProcessPath).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(typeof(Program).Assembly.Location))
            throw new InvalidOperationException("استخدم إصدار Windows المستقل لتثبيت الخدمة.");
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "XwormKiller");
        foreach (var folder in new[] { root, Path.GetDirectoryName(path) })
        {
            var directory = Directory.CreateDirectory(folder);
            if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint) || SharedWriteAccess(directory))
                throw new IOException("لا يمكن التثبيت في مجلد مرتبط أو متاح للكتابة العامة.");
        }
        if (!File.Exists(path))
        {
            // Create a fresh file inheriting the protected installation directory's permissions.
            using var from = File.OpenRead(Environment.ProcessPath);
            string stage = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                using (var output = new FileStream(stage, FileMode.CreateNew, FileAccess.Write)) from.CopyTo(output);
                File.Move(stage, path, false);
            }
            finally { File.Delete(stage); }
        }
        if (!Program.CanRegisterElevatedLaunch(out string note, path)) throw new IOException(note);
        string current = Program.Sha256OfFile(Environment.ProcessPath);
        if (current.Length != 64 || Program.Sha256OfFile(path) != current)
            throw new IOException("توجد نسخة مختلفة في مجلد التثبيت. لم تُستبدل.");
    }

    internal static string Configure(GuardSettings settings, bool enable)
    {
        string file = Destination;
        bool installed = ServiceHost.IsInstalled(), task = Program.ScheduledTaskExists();
        if (!Program.isElevated) throw new UnauthorizedAccessException("يتطلب ضبط بدء النظام صلاحيات مسؤول.");
        if (installed && !OwnService(file) || task && !OwnTask(file, enable))
            throw new InvalidOperationException("توجد خدمة أو مهمة معطّلة أو بإعدادات مختلفة. راجع النسخة المثبتة قبل المتابعة.");
        string note;
        if (!enable)
        {
            if (task && !Program.SetScheduledTask(false, out note)) throw new IOException(note);
            if (installed && !ServiceHost.Uninstall(out note)) throw new IOException(note);
            settings.AutoStartTask = false;
            settings.ScanIntervalHours = 0;
            settings.ScanOnStart = false;
            settings.SaveChecked();
            return "أُزيلت الخدمة ومهمة الدخول وأُوقف الفحص الدوري. تبقى الحماية الفورية أثناء فتح التطبيق.";
        }

        EnsureCopy(file);
        bool createdService = false, createdTask = false;
        var prior = (settings.ScanIntervalHours, settings.AutoStartTask, settings.ScanOnStart, settings.Realtime);
        try
        {
            if (!installed)
            {
                if (!ServiceHost.Install(out note, file)) throw new IOException(note);
                createdService = true;
            }
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceHost.ServiceName);
            if (!OwnService(file) || Convert.ToInt32(key?.GetValue("Start")) != 2)
                throw new IOException("تحقق من أن الخدمة مضبوطة على التشغيل التلقائي.");
            if (!task)
            {
                if (!Program.SetScheduledTask(true, out note, file)) throw new IOException(note);
                createdTask = true;
            }
            if (!OwnTask(file, true)) throw new IOException("تعذّر التحقق من مهمة تسجيل الدخول.");
            if (ServiceHost.StatusText() is not ("قيد التشغيل" or "قيد البدء") && !ServiceHost.StartService(out note))
                throw new IOException(note);
            if (!SpinWait.SpinUntil(() => ServiceHost.StatusText() == "قيد التشغيل", TimeSpan.FromSeconds(15)))
                throw new IOException("تعذّر تأكيد تشغيل الخدمة. راجع سجل الخدمة.");
            settings.AutoStartTask = settings.ScanOnStart = settings.Realtime = true;
            settings.ScanIntervalHours = 1;
            settings.SaveChecked();
            return "الخدمة تعمل الآن وتبدأ عند إقلاع Windows. يبدأ مركز الحماية عند تسجيل الدخول ويجري الفحص كل ساعة.";
        }
        catch
        {
            (settings.ScanIntervalHours, settings.AutoStartTask, settings.ScanOnStart, settings.Realtime) = prior;
            if (createdTask) Program.SetScheduledTask(false, out _);
            if (createdService) ServiceHost.Uninstall(out _);
            throw;
        }
    }
}

internal sealed partial class ProtectionForm
{
    bool configuring;
    readonly Label serviceInfo = Note("");
    void AddContinuousPage()
    {
        FormClosing += (_, e) =>
        {
            if (configuring && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
        };
        var description = new Label
        {
            Dock = DockStyle.Fill, ForeColor = Theme.Text, Padding = new Padding(10, 22, 10, 0),
            Text = "تبدأ خدمة الملفات مع إقلاع Windows وتراقب النظام حتى قبل تسجيل الدخول. تفحص مجلدات المستخدم دوريًا دون تشغيل الواجهة.\r\n\r\n" +
                "تفتح مهمة تسجيل الدخول مركز الحماية مصغّرًا، وتفعّل الفحص السريع كل ساعة ومراقبة الشبكة وUSB. يبقى الفحص العميق عند الطلب.\r\n\r\n" +
                "قد تُفوّت الاتصالات القصيرة. يتوقف الرصد أثناء إيقاف الجهاز أو سكونه. لا يؤدي إغلاق النافذة الرئيسية إلى الخروج من أيقونة الإعلام.\r\n\r\n" +
                "موقع التشغيل\r\n" + Continuous.Destination
        };
        Page("24/7", description, serviceInfo,
            Row(Button("تفعيل التشغيل المستمر…", () => ConfigureContinuous(true), true),
                Button("إلغاء التشغيل المستمر…", () => ConfigureContinuous(false)), Button("تحديث الحالة", ServiceState)));
        pages.SelectedIndexChanged += (_, _) => { if (pages.SelectedTab?.Text == "24/7") ServiceState(); };
    }

    void ServiceState() => serviceInfo.Text = $"الخدمة • {ServiceHost.StatusText()}   |   مهمة الدخول • " +
        (Program.ScheduledTaskExists() ? "موجودة" : "غير موجودة") + "   |   الفحص الدوري • " +
        (settings.ScanIntervalHours == 0 ? "معطّل" : $"كل {settings.ScanIntervalHours} ساعة");

    void ConfigureContinuous(bool enable)
    {
        if (!Confirm(this, enable ?
            $"تثبيت خدمة تلقائية ومهمة دخول بصلاحيات المسؤول وتفعيل الفحص كل ساعة؟ ستُنسخ النسخة المستقلة عند الحاجة إلى\n{Continuous.Destination}" :
            "إزالة خدمة البرنامج ومهمة الدخول وإيقاف جدولة الفحص؟ ستبقى ملفات البرنامج والسجلات.")) return;
        Run(async () =>
        {
            configuring = true;
            try
            {
                serviceInfo.Text = "جارٍ ضبط الخدمة ومهمة تسجيل الدخول…";
                var result = await System.Threading.Tasks.Task.Run(() => Continuous.Configure(settings, enable));
                if (IsDisposed) return;
                monitor.Configure(settings.Realtime, settings.ScanUsb);
                MessageBox.Show(this, result, "XwormKiller");
            }
            finally
            {
                configuring = false;
                if (!IsDisposed) ServiceState();
            }
        });
    }
}
