using System;
using System.Text;

namespace WormKiller
{
    static class Sigs
    {

        // Высокоточные маркеры XWorm (одна строка уже подозрительна).
        public static readonly string[] HighConfidence =
        {
            "XWorm",
            "Xwormmm",
            "XLogger",
            "XClient",
            "Xworm V",
            "SendPlugin",
            "savePlugin",
            "RunPlugin",
            "gotPlugin",
            "PCRestart",
            "StartDDos",
            "StopDDos",
            "StartReport",
            "offline Keylogger",
            "InjRun",
            "TrafficCounter",
            "Chrome_Killer",
            "AsyncMouse",
            "RunBotKiller",
            "XWormClient",
            "XWormServer",
            "XWormBuilder",
        };

        // Названия семейств RAT/stealer. Сами по себе бывают в чужих
        // анализаторах, поэтому вес умеренный и требует контекста.
        public static readonly string[] Families =
        {
            "AsyncRAT",
            "Quasar",
            "njRAT",
            "Remcos",
            "NanoCore",
            "DcRat",
            "VenomRAT",
            "BitRAT",
            "Warzone",
            "AveMaria",
            "RedLine",
            "Raccoon",
            "Lumma",
            "Vidar",
            "Agent Tesla",
            "AgentTesla",
            "Formbook",
            "XLoader",
            "SnakeKeylogger",
            "MassLogger",
            "HawkEye",
            "Orcus",
            "Predator the Thief",
            "StormKitty",
            "Azorult",
            "KPot",
            "StealC",
            "RisePro",
            "Meduza",
            "Rhadamanthys",
            "Zbot",
            "Meterpreter",
            "Cobalt Strike",
            "CobaltStrike",
        };
    }
}
