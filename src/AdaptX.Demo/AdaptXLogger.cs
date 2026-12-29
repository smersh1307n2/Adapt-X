/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

using System;

namespace AdaptX.Demo;

public enum LogCategory
{
    System,
    Bootstrap,
    Stun,
    Punch,
    Relay,
    Crypto,
    Vnet,
    Message,
    Stats,
    Demo,
}

public static class AdaptXLogger
{
    private static readonly object _lock = new();
    private static bool _verbose = true;

    public static bool Verbose { get => _verbose; set => _verbose = value; }

    public static void Log(LogCategory category, string message, string? nodeTag = null)
    {
        lock (_lock)
        {
            var (bg, fg, label) = GetStyle(category);
            string time = DateTime.Now.ToString("HH:mm:ss.fff");
            string tag  = nodeTag != null ? $"[{nodeTag}] " : "";

            Console.Write($"  {time} ");
            Console.BackgroundColor = bg;
            Console.ForegroundColor = ConsoleColor.Black;
            Console.Write($" {label,-10}");
            Console.ResetColor();
            Console.ForegroundColor = fg;
            Console.Write($" {tag}{message}");
            Console.ResetColor();
            Console.WriteLine();
        }
    }

    public static void Separator(string title = "")
    {
        lock (_lock)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            string line = new string('─', 60);
            if (!string.IsNullOrEmpty(title))
            {
                int pad = (58 - title.Length) / 2;
                Console.WriteLine($"  ┌{line}┐");
                Console.WriteLine($"  │{new string(' ', pad)}{title}{new string(' ', 58 - pad - title.Length)}│");
                Console.WriteLine($"  └{line}┘");
            }
            else
            {
                Console.WriteLine($"  {line}");
            }
            Console.ResetColor();
        }
    }

    private static (ConsoleColor bg, ConsoleColor fg, string label) GetStyle(LogCategory cat) => cat switch
    {
        LogCategory.System    => (ConsoleColor.DarkBlue,    ConsoleColor.Cyan,    "SYSTEM"),
        LogCategory.Bootstrap => (ConsoleColor.DarkGreen,   ConsoleColor.Green,   "BOOTSTRAP"),
        LogCategory.Stun      => (ConsoleColor.DarkCyan,    ConsoleColor.Cyan,    "STUN"),
        LogCategory.Punch     => (ConsoleColor.DarkYellow,  ConsoleColor.Yellow,  "PUNCH"),
        LogCategory.Relay     => (ConsoleColor.DarkMagenta, ConsoleColor.Magenta, "RELAY"),
        LogCategory.Crypto    => (ConsoleColor.DarkRed,     ConsoleColor.Red,     "CRYPTO"),
        LogCategory.Vnet      => (ConsoleColor.Blue,        ConsoleColor.Cyan,    "VNET"),
        LogCategory.Message   => (ConsoleColor.Green,       ConsoleColor.White,   "MESSAGE"),
        LogCategory.Stats     => (ConsoleColor.DarkGray,    ConsoleColor.Gray,    "STATS"),
        LogCategory.Demo      => (ConsoleColor.Magenta,     ConsoleColor.White,   "DEMO"),
        _                     => (ConsoleColor.DarkGray,    ConsoleColor.Gray,    "INFO"),
    };
}
