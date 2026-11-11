using System;
using System.Threading;
using System.Windows.Forms;

namespace KosherExplorer
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
#if KIOSK
            // "--settings": the local settings dialog, for an administrator at the station
            // (tray menu after leaving the kiosk). The window itself has no settings button.
            if (Array.Exists(args, a => a == "--settings"))
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                if (!IsAdmin())
                {
                    try
                    {
                        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Application.ExecutablePath, "--settings")
                        { Verb = "runas", UseShellExecute = true });
                    }
                    catch { }   // UAC refused
                    return;
                }
                var c = ConfigStore.Load(false);
                if (!PasswordForm.Authenticate(null, c)) return;
                using (var f = new SettingsForm(c)) f.ShowDialog();
                return;
            }
#endif
            using (var mutex = new Mutex(true, @"Local\KosherExplorer.SingleInstance", out bool first))
            {
                if (!first) return;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.ThreadException += (s, e) => ShowError(e.Exception);
                AppDomain.CurrentDomain.UnhandledException += (s, e) => ShowError(e.ExceptionObject as Exception);
                Application.Run(new MainForm(ConfigStore.Load()));
            }
        }

#if KIOSK
        static bool IsAdmin()
        {
            using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
#endif

        static void ShowError(Exception ex)
        {
            try
            {
                MessageBox.Show("אירעה שגיאה:\n" + ex?.Message, "סייר כשר", MessageBoxButtons.OK, MessageBoxIcon.Error,
                    MessageBoxDefaultButton.Button1, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
            }
            catch { }
        }
    }
}
