import 'package:flutter/material.dart';

/// Mastercoin Blue brand palette matching Mastercoin-Qt (PR #187) and
/// mastercoin-desktop (PR #190), refined for native iOS & macOS depth.
class MastercoinColors {
  static const Color primaryBlue = Color(0xFF0A84C6);
  static const Color deepBlue = Color(0xFF063B70);
  static const Color brightCyan = Color(0xFF38BDF8);
  static const Color shieldedEmerald = Color(0xFF10B981);
  static const Color warningAmber = Color(0xFFF59E0B);
  static const Color dangerRed = Color(0xFFEF4444);

  // Obsidian-sapphire layered dark palette (Apple-native contrast)
  static const Color darkBg = Color(0xFF050B14);
  static const Color darkSurface = Color(0xFF0B1626);
  static const Color darkCard = Color(0xFF0F1E33);
  static const Color darkBorder = Color(0xFF1E3756);

  // Clean ceramic light palette
  static const Color lightBg = Color(0xFFF2F6FB);
  static const Color lightCard = Color(0xFFFFFFFF);
}

class MastercoinTheme {
  static ThemeData dark() {
    final scheme = ColorScheme.fromSeed(
      seedColor: MastercoinColors.primaryBlue,
      brightness: Brightness.dark,
      primary: MastercoinColors.brightCyan,
      secondary: MastercoinColors.shieldedEmerald,
      surface: MastercoinColors.darkSurface,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: MastercoinColors.darkBg,
      appBarTheme: const AppBarTheme(
        backgroundColor: MastercoinColors.darkBg,
        surfaceTintColor: Colors.transparent,
        foregroundColor: Colors.white,
        elevation: 0,
        centerTitle: false,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: MastercoinColors.darkSurface,
        surfaceTintColor: Colors.transparent,
        indicatorColor: MastercoinColors.primaryBlue.withValues(alpha: 0.28),
        height: 68,
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          final selected = states.contains(WidgetState.selected);
          return TextStyle(
            fontSize: 11.5,
            fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
            color: selected
                ? MastercoinColors.brightCyan
                : Colors.white.withValues(alpha: 0.62),
          );
        }),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: MastercoinColors.darkSurface,
        indicatorColor: MastercoinColors.primaryBlue.withValues(alpha: 0.28),
        selectedIconTheme:
            const IconThemeData(color: MastercoinColors.brightCyan),
        unselectedIconTheme:
            IconThemeData(color: Colors.white.withValues(alpha: 0.58)),
        selectedLabelTextStyle: const TextStyle(
          color: Colors.white,
          fontWeight: FontWeight.w700,
          fontSize: 13,
        ),
        unselectedLabelTextStyle: TextStyle(
          color: Colors.white.withValues(alpha: 0.65),
          fontWeight: FontWeight.w500,
          fontSize: 13,
        ),
      ),
      cardTheme: CardThemeData(
        color: MastercoinColors.darkCard,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(18),
          side: BorderSide(
            color: MastercoinColors.brightCyan.withValues(alpha: 0.14),
          ),
        ),
        margin: const EdgeInsets.symmetric(vertical: 6),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: MastercoinColors.darkSurface,
        selectedColor: MastercoinColors.primaryBlue.withValues(alpha: 0.32),
        side: BorderSide(
          color: MastercoinColors.brightCyan.withValues(alpha: 0.20),
        ),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(999)),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: const Color(0xFF0A1422),
        contentPadding:
            const EdgeInsets.symmetric(horizontal: 16, vertical: 15),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: MastercoinColors.darkBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: MastercoinColors.darkBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide:
              const BorderSide(color: MastercoinColors.brightCyan, width: 1.5),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: MastercoinColors.primaryBlue,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 15),
          textStyle: const TextStyle(
            fontSize: 15,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.1,
          ),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: MastercoinColors.brightCyan,
          side: BorderSide(
            color: MastercoinColors.brightCyan.withValues(alpha: 0.36),
          ),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
          ),
        ),
      ),
      segmentedButtonTheme: SegmentedButtonThemeData(
        style: ButtonStyle(
          shape: WidgetStatePropertyAll(
            RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
          ),
        ),
      ),
      dividerTheme: DividerThemeData(
        color: MastercoinColors.brightCyan.withValues(alpha: 0.10),
        thickness: 1,
      ),
      snackBarTheme: SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      ),
    );
  }

  static ThemeData light() {
    final scheme = ColorScheme.fromSeed(
      seedColor: MastercoinColors.primaryBlue,
      brightness: Brightness.light,
      primary: MastercoinColors.primaryBlue,
      secondary: MastercoinColors.shieldedEmerald,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: scheme,
      scaffoldBackgroundColor: MastercoinColors.lightBg,
      appBarTheme: const AppBarTheme(
        backgroundColor: MastercoinColors.lightBg,
        surfaceTintColor: Colors.transparent,
        foregroundColor: MastercoinColors.deepBlue,
        elevation: 0,
        centerTitle: false,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: Colors.white,
        surfaceTintColor: Colors.transparent,
        indicatorColor: MastercoinColors.primaryBlue.withValues(alpha: 0.14),
        height: 68,
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: Colors.white,
        indicatorColor: MastercoinColors.primaryBlue.withValues(alpha: 0.14),
      ),
      cardTheme: CardThemeData(
        color: MastercoinColors.lightCard,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(18),
          side: BorderSide(
            color: MastercoinColors.primaryBlue.withValues(alpha: 0.14),
          ),
        ),
        margin: const EdgeInsets.symmetric(vertical: 6),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: Colors.white,
        contentPadding:
            const EdgeInsets.symmetric(horizontal: 16, vertical: 15),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide(
            color: MastercoinColors.primaryBlue.withValues(alpha: 0.22),
          ),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide(
            color: MastercoinColors.primaryBlue.withValues(alpha: 0.18),
          ),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide:
              const BorderSide(color: MastercoinColors.primaryBlue, width: 1.5),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: MastercoinColors.primaryBlue,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 15),
          textStyle: const TextStyle(
            fontSize: 15,
            fontWeight: FontWeight.w700,
          ),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
          ),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      ),
    );
  }
}
