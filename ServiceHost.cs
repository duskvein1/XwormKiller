using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace WormKiller
{
    // Минимальный хост службы Windows без пакета System.ServiceProcess.
    // SCM запускает наш exe без аргументов; StartServiceCtrlDispatcher
    // сообщает об этом. Если exe запущен обычным способом (двойной щелчок,
    // консоль), вызов сразу возвращает false с ошибкой 1063 и работает
    // обычный режим окна/консоли.
    internal static class ServiceHost
    {
        internal const string ServiceName = "XwormKiller";
        internal const string DisplayName = "XwormKiller real-time protection";

        // ---- константы SCM ----
        const int SERVICE_WIN32_OWN_PROCESS = 0x00000010;
        const int SERVICE_ACCEPT_STOP = 0x00000001;
        const int SERVICE_ACCEPT_SHUTDOWN = 0x00000004;

        const int SERVICE_STOPPED = 1;
        const int SERVICE_START_PENDING = 2;
        const int SERVICE_STOP_PENDING = 3;
        const int SERVICE_RUNNING = 4;

        const int SERVICE_CONTROL_STOP = 1;
        const int SERVICE_CONTROL_INTERROGATE = 4;
        const int SERVICE_CONTROL_SHUTDOWN = 5;

        const int ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063;

        [StructLayout(LayoutKind.Sequential)]
        struct ServiceTableEntry
        {
            public IntPtr Name;
            public IntPtr Proc;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct ServiceStatus
        {
            public int ServiceType;
            public int CurrentState;
            public int ControlsAccepted;
            public int Win32ExitCode;
            public int ServiceSpecificExitCode;
            public int CheckPoint;
            public int WaitHint;
        }

        delegate void ServiceMainDelegate(int argc, IntPtr argv);
        delegate int HandlerExDelegate(int control, int eventType, IntPtr eventData, IntPtr context);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool StartServiceCtrlDispatcher([In] ServiceTableEntry[] table);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr RegisterServiceCtrlHandlerEx(
            string serviceName, HandlerExDelegate handler, IntPtr context);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr OpenSCManager(string machine, string database, int access);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr OpenService(IntPtr scm, string name, int access);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool QueryServiceStatus(IntPtr service, ref ServiceStatus status);

        [DllImport("advapi32.dll")]
        static extern bool CloseServiceHandle(IntPtr handle);

        // Ссылки на делегаты обязаны жить, пока служба работает:
        // иначе GC освободит их и SCM вызовет освобождённый код.
        static ServiceMainDelegate mainDelegate;
        static HandlerExDelegate handlerDelegate;

        static IntPtr statusHandle = IntPtr.Zero;
        static ManualResetEvent stopRequested;
        static ManualResetEvent workerFinished;
        static int currentState = SERVICE_START_PENDING;

        // true — процесс был запущен SCM и служба отработала до остановки;
        // false — обычный запуск, надо идти в окно/консоль.
        internal static bool TryRunAsService()
        {
            mainDelegate = ServiceMain;

            IntPtr namePtr = Marshal.StringToHGlobalUni(ServiceName);
            var table = new ServiceTableEntry[2];
            table[0].Name = namePtr;
            table[0].Proc = Marshal.GetFunctionPointerForDelegate(mainDelegate);

            try
            {
                if (StartServiceCtrlDispatcher(table)) return true;

                int error = Marshal.GetLastWin32Error();
                if (error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) return false;

                throw new InvalidOperationException(
                    "خطأ StartServiceCtrlDispatcher: " + error);
            }
            finally
            {
                Marshal.FreeHGlobal(namePtr);
            }
        }

        static void ServiceMain(int argc, IntPtr argv)
        {
            handlerDelegate = Handler;
            statusHandle = RegisterServiceCtrlHandlerEx(ServiceName, handlerDelegate, IntPtr.Zero);
            if (statusHandle == IntPtr.Zero) return;

            stopRequested = new ManualResetEvent(false);
            workerFinished = new ManualResetEvent(false);

            ReportStatus(SERVICE_START_PENDING, 20000);
            using var ready = new ManualResetEvent(false);

            var worker = new Thread(() =>
            {
                try { ServiceMode.Run(stopRequested, ready); }
                catch (Exception ex) { ServiceMode.LogCrash(ex); }
                finally
                {
                    try { workerFinished.Set(); } catch { }
                }
            })
            {
                IsBackground = true,
                Name = "XwormKiller service"
            };
            worker.Start();

            // A worker can fail before the file watchers and the periodic scanner are ready.
            int signal = WaitHandle.WaitAny(new WaitHandle[] { workerFinished, stopRequested, ready }, 15000);
            if (signal == 2)
            {
                ReportStatus(SERVICE_RUNNING, 0);
                WaitHandle.WaitAny(new WaitHandle[] { stopRequested, workerFinished });
            }
            stopRequested.Set();
            ReportStatus(SERVICE_STOP_PENDING, 15000);

            // Даём защите корректно закрыться: дождаться освобождения
            // наблюдателей, потом сообщить SCM об остановке.
            workerFinished.WaitOne(12000);

            ReportStatus(SERVICE_STOPPED, 0);
        }

        static int Handler(int control, int eventType, IntPtr eventData, IntPtr context)
        {
            try
            {
                switch (control)
                {
                    case SERVICE_CONTROL_STOP:
                    case SERVICE_CONTROL_SHUTDOWN:
                        ReportStatus(SERVICE_STOP_PENDING, 15000);
                        try { stopRequested.Set(); } catch { }
                        break;

                    case SERVICE_CONTROL_INTERROGATE:
                        ReportStatus(currentState, 0);
                        break;
                }
            }
            catch { }

            return 0;
        }

        static void ReportStatus(int state, int waitHint)
        {
            currentState = state;

            if (statusHandle == IntPtr.Zero) return;

            var status = new ServiceStatus
            {
                ServiceType = SERVICE_WIN32_OWN_PROCESS,
                CurrentState = state,
                ControlsAccepted = state == SERVICE_RUNNING
                    ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                    : 0,
                Win32ExitCode = 0,
                ServiceSpecificExitCode = 0,
                CheckPoint = 0,
                WaitHint = waitHint
            };

            try { SetServiceStatus(statusHandle, ref status); } catch { }
        }

        // ------------------------------------------------------------------
        //                     Состояние службы (для консоли и GUI)
        // ------------------------------------------------------------------
        internal static bool IsInstalled()
        {
            string state;
            return QueryState(out state);
        }

        internal static string StatusText()
        {
            string state;
            if (!QueryState(out state)) return "غير مثبتة";

            switch (state)
            {
                case "running": return "قيد التشغيل";
                case "stopped": return "متوقفة";
                case "start_pending": return "قيد البدء";
                case "stop_pending": return "قيد الإيقاف";
                case "paused": return "موقوفة مؤقتًا";
                case "pause_pending": return "قيد التعليق";
                case "continue_pending": return "قيد الاستئناف";
                default: return "الحالة " + state;
            }
        }

        static bool QueryState(out string state)
        {
            state = "";

            IntPtr scm = IntPtr.Zero;
            IntPtr service = IntPtr.Zero;
            try
            {
                scm = OpenSCManager(null, null, 0x0001);            // SC_MANAGER_CONNECT
                if (scm == IntPtr.Zero) return false;

                service = OpenService(scm, ServiceName, 0x0004);     // SERVICE_QUERY_STATUS
                if (service == IntPtr.Zero) return false;

                var status = new ServiceStatus();
                if (!QueryServiceStatus(service, ref status)) return false;

                switch (status.CurrentState)
                {
                    case SERVICE_STOPPED: state = "stopped"; break;
                    case SERVICE_START_PENDING: state = "start_pending"; break;
                    case SERVICE_STOP_PENDING: state = "stop_pending"; break;
                    case SERVICE_RUNNING: state = "running"; break;
                    case 6: state = "continue_pending"; break;
                    case 7: state = "paused"; break;
                    default: state = status.CurrentState.ToString(); break;
                }

                return true;
            }
            catch { return false; }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }

        // ------------------------------------------------------------------
        //                     Установка и удаление (SCM API)
        // ------------------------------------------------------------------
        const int SC_MANAGER_CONNECT = 0x0001;
        const int SC_MANAGER_CREATE_SERVICE = 0x0002;

        const int SERVICE_QUERY_STATUS = 0x0004;
        const int SERVICE_START = 0x0010;
        const int SERVICE_STOP = 0x0020;
        const int SERVICE_ALL_ACCESS = 0x000F01FF;

        const int SERVICE_AUTO_START = 0x00000002;
        const int SERVICE_ERROR_NORMAL = 0x00000001;

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CreateService(IntPtr scm, string name, string displayName,
            int desiredAccess, int serviceType, int startType, int errorControl,
            string binaryPath, string loadOrderGroup, IntPtr tagId,
            string dependencies, string startName, string password);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool DeleteService(IntPtr service);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool StartService(IntPtr service, int argCount, IntPtr args);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool ControlService(IntPtr service, int control, ref ServiceStatus status);

        // Тексты W32-ошибок SCM — без sc.exe и без локали консоли.
        internal static string ScmError(int code)
        {
            switch (code)
            {
                case 5: return "تلزم صلاحيات المسؤول";
                case 1060: return "الخدمة غير مثبتة";
                case 1072: return "الخدمة قيد الإزالة. أعد تشغيل الجهاز.";
                case 1073: return "الخدمة مثبتة مسبقًا";
                case 1056: return "الخدمة تعمل بالفعل";
                case 1051: return "توجد خدمات تعتمد على هذه الخدمة";
                case 1062: return "الخدمة متوقفة";
                case 1061: return "الخدمة لا تقبل الأوامر حاليًا";
                default: return "رمز الخطأ " + code;
            }
        }

        internal static bool Install(out string note, string installedPath = null)
        {
            if (!Program.CanRegisterElevatedLaunch(out note, installedPath)) return false;

            string binary = "\"" + (installedPath ?? Environment.ProcessPath) + "\" --service";

            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CREATE_SERVICE);
            if (scm == IntPtr.Zero)
            {
                note = ScmError(Marshal.GetLastWin32Error());
                return false;
            }

            IntPtr service = IntPtr.Zero;
            try
            {
                service = CreateService(scm, ServiceName, DisplayName + " " + Program.AppVersion,
                    SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                    binary, null, IntPtr.Zero, null, "LocalSystem", null);

                if (service == IntPtr.Zero)
                {
                    note = ScmError(Marshal.GetLastWin32Error());
                    return false;
                }

                note = "أُنشئت الخدمة: " + binary;
                return true;
            }
            catch (Exception ex)
            {
                note = ex.Message;
                return false;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }

        internal static bool Uninstall(out string note)
        {
            note = "";

            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero) { note = ScmError(Marshal.GetLastWin32Error()); return false; }

            IntPtr service = IntPtr.Zero;
            try
            {
                service = OpenService(scm, ServiceName, SERVICE_STOP | 0x10000 /*DELETE*/);
                if (service == IntPtr.Zero) { note = ScmError(Marshal.GetLastWin32Error()); return false; }

                var status = new ServiceStatus();
                try { ControlService(service, SERVICE_CONTROL_STOP, ref status); } catch { }

                if (!DeleteService(service))
                {
                    note = ScmError(Marshal.GetLastWin32Error());
                    return false;
                }

                note = "أُزيلت الخدمة";
                return true;
            }
            catch (Exception ex)
            {
                note = ex.Message;
                return false;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }

        internal static bool StartService(out string note)
        {
            note = "";
            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero) { note = ScmError(Marshal.GetLastWin32Error()); return false; }

            IntPtr service = IntPtr.Zero;
            try
            {
                service = OpenService(scm, ServiceName, SERVICE_START);
                if (service == IntPtr.Zero) { note = ScmError(Marshal.GetLastWin32Error()); return false; }

                if (!StartService(service, 0, IntPtr.Zero))
                {
                    note = ScmError(Marshal.GetLastWin32Error());
                    return false;
                }

                note = "بدأت الخدمة";
                return true;
            }
            catch (Exception ex)
            {
                note = ex.Message;
                return false;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }

        internal static bool StopService(out string note)
        {
            note = "";
            IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero) { note = ScmError(Marshal.GetLastWin32Error()); return false; }

            IntPtr service = IntPtr.Zero;
            try
            {
                service = OpenService(scm, ServiceName, SERVICE_STOP);
                if (service == IntPtr.Zero) { note = ScmError(Marshal.GetLastWin32Error()); return false; }

                var status = new ServiceStatus();
                if (!ControlService(service, SERVICE_CONTROL_STOP, ref status))
                {
                    note = ScmError(Marshal.GetLastWin32Error());
                    return false;
                }

                note = "توقّفت الخدمة";
                return true;
            }
            catch (Exception ex)
            {
                note = ex.Message;
                return false;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(scm);
            }
        }
    }
}
