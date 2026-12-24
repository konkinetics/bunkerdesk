//! Zero-crate locale-aware date and time formatting for BunkerDesk.
//!
//! Detects regional date order (`YYYY-MM-DD`, `DD.MM.YYYY`, `DD/MM/YYYY`, `MM/DD/YYYY`)
//! and 12h/24h clock cycle from POSIX locale environment variables (`LC_ALL` -> `LC_TIME` -> `LANG`)
//! without calling `setlocale` (which is unsafe in multi-threaded Rust) and without emitting
//! non-English month or weekday names (`AM`/`PM` in ASCII English only).

use std::time::{SystemTime, UNIX_EPOCH};

/// Regional calendar date component ordering and separator style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateOrder {
    /// ISO 8601 `YYYY-MM-DD` (e.g., `C`, `POSIX`, `en_DK`, `en_CA`, `sv_*`, `lt_*`, `hu_*`, `ja_*`, `ko_*`, `zh_*`).
    YmdDash,
    /// European dot-separated `DD.MM.YYYY` (e.g., `AT`, `CH`, `CZ`, `DE`, `FI`, `NO`, `PL`, `RO`, `SK`, `TR`).
    DmyDot,
    /// Slash-separated `DD/MM/YYYY` (e.g., `GB`, `IE`, `AU`, `NZ`, `IN`, `ZA`, `SG`, `FR`, `IT`, `ES`, `PT`, `BR`, `MX`, `AR`, `NL`, `BE`, `GR`, `IL`).
    DmySlash,
    /// US slash-separated `MM/DD/YYYY` (e.g., `US`, `PH`).
    MdySlash,
}

/// 12-hour vs 24-hour wall-clock cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockCycle {
    /// 24-hour clock (`14:05` / `14:05:09`).
    H24,
    /// 12-hour clock with ASCII `AM`/`PM` (`02:05 PM` / `02:05:09 PM`).
    H12AmPm,
}

/// Combined regional date and time formatting style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionalTimeStyle {
    /// Calendar date ordering.
    pub date_order: DateOrder,
    /// Clock cycle (24-hour or 12-hour with AM/PM).
    pub clock: ClockCycle,
}

/// Detects [`RegionalTimeStyle`] from explicit POSIX locale environment variable values.
///
/// Follows strict POSIX precedence (`LC_ALL` -> `LC_TIME` -> `LANG`), taking the first
/// non-empty trimmed value.
pub fn detect_time_style_from_vars(
    lc_all: Option<&str>,
    lc_time: Option<&str>,
    lang: Option<&str>,
) -> RegionalTimeStyle {
    let raw = [lc_all, lc_time, lang]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("");

    let stripped = raw.split(['.', '@']).next().unwrap_or("").trim();
    let normalized = stripped.replace('-', "_");
    let lower = normalized.to_ascii_lowercase();

    if lower.is_empty() || lower == "c" || lower == "posix" {
        return RegionalTimeStyle {
            date_order: DateOrder::YmdDash,
            clock: ClockCycle::H24,
        };
    }

    let (lang_part, region_part) = match normalized.split_once('_') {
        Some((l, r)) => {
            let l_low = l.trim().to_ascii_lowercase();
            let r_up = r.trim().to_ascii_uppercase();
            let region = if r_up.is_empty() { None } else { Some(r_up) };
            (l_low, region)
        }
        None => (lower, None),
    };

    let region_ref = region_part.as_deref();

    let clock = match region_ref {
        Some("US" | "PH" | "AU" | "NZ" | "IN") => ClockCycle::H12AmPm,
        _ => ClockCycle::H24,
    };

    let date_order = if matches!(region_ref, Some("US" | "PH")) {
        DateOrder::MdySlash
    } else if matches!((lang_part.as_str(), region_ref), ("en", Some("DK" | "CA")))
        || matches!(
            region_ref,
            Some("SE" | "LT" | "HU" | "JP" | "KR" | "CN" | "TW" | "HK")
        )
        || matches!(lang_part.as_str(), "sv" | "lt" | "hu" | "ja" | "ko" | "zh")
    {
        DateOrder::YmdDash
    } else if matches!(
        region_ref,
        Some(
            "AM" | "AT"
                | "AZ"
                | "BG"
                | "BY"
                | "CH"
                | "CZ"
                | "DE"
                | "EE"
                | "FI"
                | "GE"
                | "HR"
                | "KZ"
                | "LV"
                | "NO"
                | "PL"
                | "RO"
                | "RS"
                | "RU"
                | "SI"
                | "SK"
                | "TR"
                | "UA"
        )
    ) || (region_ref.is_none()
        && matches!(
            lang_part.as_str(),
            "be" | "bg"
                | "cs"
                | "de"
                | "et"
                | "fi"
                | "hr"
                | "lv"
                | "nb"
                | "nn"
                | "no"
                | "pl"
                | "ro"
                | "ru"
                | "sk"
                | "sl"
                | "sr"
                | "tr"
                | "uk"
        ))
    {
        DateOrder::DmyDot
    } else if region_ref.is_some() {
        DateOrder::DmySlash
    } else {
        DateOrder::YmdDash
    };

    RegionalTimeStyle { date_order, clock }
}

/// Detects the current process [`RegionalTimeStyle`] from `LC_ALL`, `LC_TIME`, and `LANG`.
pub fn detect_system_time_style() -> RegionalTimeStyle {
    let lc_all = std::env::var("LC_ALL").ok();
    let lc_time = std::env::var("LC_TIME").ok();
    let lang = std::env::var("LANG").ok();
    detect_time_style_from_vars(lc_all.as_deref(), lc_time.as_deref(), lang.as_deref())
}

#[cfg(unix)]
#[repr(C)]
struct PosixTmBuf {
    tm_sec: std::ffi::c_int,
    tm_min: std::ffi::c_int,
    tm_hour: std::ffi::c_int,
    tm_mday: std::ffi::c_int,
    tm_mon: std::ffi::c_int,
    tm_year: std::ffi::c_int,
    tm_wday: std::ffi::c_int,
    tm_yday: std::ffi::c_int,
    tm_isdst: std::ffi::c_int,
    _abi_pad: [u64; 8],
}

#[derive(Debug, Clone, Copy)]
struct CivilDateTime {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
}

fn unix_secs_to_utc_parts(ts: i64) -> CivilDateTime {
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;

    CivilDateTime {
        year,
        month: m as u32,
        day: d as u32,
        hour,
        min,
        sec,
    }
}

fn unix_secs_to_local_parts(unix_secs: u64) -> Option<CivilDateTime> {
    let ts = i64::try_from(unix_secs).ok()?;

    #[cfg(unix)]
    {
        extern "C" {
            fn localtime_r(timep: *const i64, result: *mut PosixTmBuf) -> *mut PosixTmBuf;
        }
        let mut tm = PosixTmBuf {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            _abi_pad: [0; 8],
        };
        let res = unsafe { localtime_r(&ts, &mut tm) };
        if !res.is_null() {
            return Some(CivilDateTime {
                year: tm.tm_year + 1900,
                month: (tm.tm_mon + 1).clamp(1, 12) as u32,
                day: tm.tm_mday.clamp(1, 31) as u32,
                hour: tm.tm_hour.clamp(0, 23) as u32,
                min: tm.tm_min.clamp(0, 59) as u32,
                sec: tm.tm_sec.clamp(0, 59) as u32,
            });
        }
    }

    Some(unix_secs_to_utc_parts(ts))
}

/// Formats numeric calendar date parts according to `style.date_order`.
pub fn format_date_parts_with_style(
    year: i32,
    month: u32,
    day: u32,
    style: RegionalTimeStyle,
) -> String {
    match style.date_order {
        DateOrder::YmdDash => format!("{:04}-{:02}-{:02}", year, month, day),
        DateOrder::DmyDot => format!("{:02}.{:02}.{:04}", day, month, year),
        DateOrder::DmySlash => format!("{:02}/{:02}/{:04}", day, month, year),
        DateOrder::MdySlash => format!("{:02}/{:02}/{:04}", month, day, year),
    }
}

fn to_12h(hour: u32) -> (u32, &'static str) {
    match hour % 24 {
        0 => (12, "AM"),
        h @ 1..=11 => (h, "AM"),
        12 => (12, "PM"),
        h => (h - 12, "PM"),
    }
}

/// Formats hours and minutes according to `style.clock`.
pub fn format_hm_with_style(hour: u32, min: u32, style: RegionalTimeStyle) -> String {
    match style.clock {
        ClockCycle::H24 => format!("{:02}:{:02}", hour, min),
        ClockCycle::H12AmPm => {
            let (h12, suffix) = to_12h(hour);
            format!("{:02}:{:02} {}", h12, min, suffix)
        }
    }
}

/// Formats hours, minutes, and seconds according to `style.clock`.
pub fn format_hms_with_style(hour: u32, min: u32, sec: u32, style: RegionalTimeStyle) -> String {
    match style.clock {
        ClockCycle::H24 => format!("{:02}:{:02}:{:02}", hour, min, sec),
        ClockCycle::H12AmPm => {
            let (h12, suffix) = to_12h(hour);
            format!("{:02}:{:02}:{:02} {}", h12, min, sec, suffix)
        }
    }
}

/// Formats a strict `"YYYY-MM-DD"` date string according to `style.date_order`.
///
/// If `iso_ymd` does not match `"YYYY-MM-DD"` with valid ranges (`1..=12` month, `1..=31` day),
/// returns `iso_ymd.trim().to_string()` unchanged.
pub fn format_iso_ymd_with_style(iso_ymd: &str, style: RegionalTimeStyle) -> String {
    let trimmed = iso_ymd.trim();
    let mut parts = trimmed.split('-');
    let (Some(y_s), Some(m_s), Some(d_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return trimmed.to_string();
    };

    if y_s.len() != 4
        || m_s.len() != 2
        || d_s.len() != 2
        || !y_s.bytes().all(|b| b.is_ascii_digit())
        || !m_s.bytes().all(|b| b.is_ascii_digit())
        || !d_s.bytes().all(|b| b.is_ascii_digit())
    {
        return trimmed.to_string();
    }

    let (Ok(year), Ok(month), Ok(day)) =
        (y_s.parse::<i32>(), m_s.parse::<u32>(), d_s.parse::<u32>())
    else {
        return trimmed.to_string();
    };

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return trimmed.to_string();
    }

    format_date_parts_with_style(year, month, day, style)
}

/// Formats a strict `"YYYY-MM-DD"` date string using the system's detected [`RegionalTimeStyle`].
pub fn format_iso_ymd_local(iso_ymd: &str) -> String {
    format_iso_ymd_with_style(iso_ymd, detect_system_time_style())
}

/// Formats a Unix timestamp (seconds) in the local timezone using `style`.
///
/// Returns `"—"` when `unix_secs == 0` or out of range.
pub fn format_unix_datetime_local_with_style(unix_secs: u64, style: RegionalTimeStyle) -> String {
    if unix_secs == 0 {
        return "—".to_string();
    }
    let Some(dt) = unix_secs_to_local_parts(unix_secs) else {
        return "—".to_string();
    };
    let date = format_date_parts_with_style(dt.year, dt.month, dt.day, style);
    let time = format_hm_with_style(dt.hour, dt.min, style);
    format!("{} {}", date, time)
}

/// Formats a Unix timestamp (seconds) in the local timezone using the system's detected [`RegionalTimeStyle`].
pub fn format_unix_datetime_local(unix_secs: u64) -> String {
    format_unix_datetime_local_with_style(unix_secs, detect_system_time_style())
}

/// Formats a Unix timestamp (seconds) with seconds precision in the local timezone using `style`.
///
/// Returns `"—"` when `unix_secs == 0` or out of range.
pub fn format_unix_datetime_hms_local_with_style(
    unix_secs: u64,
    style: RegionalTimeStyle,
) -> String {
    if unix_secs == 0 {
        return "—".to_string();
    }
    let Some(dt) = unix_secs_to_local_parts(unix_secs) else {
        return "—".to_string();
    };
    let date = format_date_parts_with_style(dt.year, dt.month, dt.day, style);
    let time = format_hms_with_style(dt.hour, dt.min, dt.sec, style);
    format!("{} {}", date, time)
}

/// Formats a Unix timestamp (seconds) with seconds precision in the local timezone using the system's detected [`RegionalTimeStyle`].
pub fn format_unix_datetime_hms_local(unix_secs: u64) -> String {
    format_unix_datetime_hms_local_with_style(unix_secs, detect_system_time_style())
}

/// Formats the current local wall-clock time (`HH:MM:SS` or `hh:MM:SS AM/PM`) using the system's detected [`RegionalTimeStyle`].
pub fn format_current_time_local_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let style = detect_system_time_style();
    match unix_secs_to_local_parts(secs) {
        Some(dt) => format_hms_with_style(dt.hour, dt.min, dt.sec, style),
        None => format!("{}s", secs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_locale_precedence_and_regional_styles() {
        // LC_ALL beats LC_TIME beats LANG
        let style = detect_time_style_from_vars(
            Some("en_US.UTF-8"),
            Some("fr_FR.UTF-8"),
            Some("de_DE.UTF-8"),
        );
        assert_eq!(
            style,
            RegionalTimeStyle {
                date_order: DateOrder::MdySlash,
                clock: ClockCycle::H12AmPm,
            }
        );

        // LC_TIME beats LANG when LC_ALL is empty
        let style =
            detect_time_style_from_vars(Some("   "), Some("de_CH.UTF-8"), Some("en_US.UTF-8"));
        assert_eq!(
            style,
            RegionalTimeStyle {
                date_order: DateOrder::DmyDot,
                clock: ClockCycle::H24,
            }
        );

        let cases = [
            ("de_CH.UTF-8", DateOrder::DmyDot, ClockCycle::H24),
            ("pl_PL.UTF-8", DateOrder::DmyDot, ClockCycle::H24),
            ("de_DE.UTF-8@euro", DateOrder::DmyDot, ClockCycle::H24),
            ("en_US.UTF-8", DateOrder::MdySlash, ClockCycle::H12AmPm),
            ("en_GB.UTF-8", DateOrder::DmySlash, ClockCycle::H24),
            ("en_AU.UTF-8", DateOrder::DmySlash, ClockCycle::H12AmPm),
            ("en_DK.UTF-8", DateOrder::YmdDash, ClockCycle::H24),
            ("ja_JP.UTF-8", DateOrder::YmdDash, ClockCycle::H24),
            ("C", DateOrder::YmdDash, ClockCycle::H24),
            ("POSIX", DateOrder::YmdDash, ClockCycle::H24),
        ];

        for (loc, expected_date, expected_clock) in cases {
            assert_eq!(
                detect_time_style_from_vars(None, None, Some(loc)),
                RegionalTimeStyle {
                    date_order: expected_date,
                    clock: expected_clock,
                },
                "Mismatch for locale {}",
                loc
            );
        }

        assert_eq!(
            detect_time_style_from_vars(None, None, None),
            RegionalTimeStyle {
                date_order: DateOrder::YmdDash,
                clock: ClockCycle::H24,
            }
        );
    }

    #[test]
    fn test_format_iso_ymd_and_12h_24h_boundaries() {
        let h12 = RegionalTimeStyle {
            date_order: DateOrder::MdySlash,
            clock: ClockCycle::H12AmPm,
        };
        let h24 = RegionalTimeStyle {
            date_order: DateOrder::DmyDot,
            clock: ClockCycle::H24,
        };

        assert_eq!(format_hm_with_style(0, 5, h12), "12:05 AM");
        assert_eq!(format_hm_with_style(12, 30, h12), "12:30 PM");
        assert_eq!(format_hms_with_style(15, 45, 9, h12), "03:45:09 PM");
        assert_eq!(format_hm_with_style(0, 5, h24), "00:05");
        assert_eq!(format_hms_with_style(15, 45, 9, h24), "15:45:09");

        let dmy_dot = RegionalTimeStyle {
            date_order: DateOrder::DmyDot,
            clock: ClockCycle::H24,
        };
        let mdy_slash = RegionalTimeStyle {
            date_order: DateOrder::MdySlash,
            clock: ClockCycle::H12AmPm,
        };
        let dmy_slash = RegionalTimeStyle {
            date_order: DateOrder::DmySlash,
            clock: ClockCycle::H24,
        };
        let ymd_dash = RegionalTimeStyle {
            date_order: DateOrder::YmdDash,
            clock: ClockCycle::H24,
        };

        assert_eq!(
            format_iso_ymd_with_style("2026-12-13", dmy_dot),
            "13.12.2026"
        );
        assert_eq!(
            format_iso_ymd_with_style("2026-12-13", mdy_slash),
            "12/13/2026"
        );
        assert_eq!(
            format_iso_ymd_with_style("2026-12-13", dmy_slash),
            "13/12/2026"
        );
        assert_eq!(
            format_iso_ymd_with_style("2026-12-13", ymd_dash),
            "2026-12-13"
        );

        // Graceful passthrough on malformed strings
        assert_eq!(
            format_iso_ymd_with_style("  Perpetual  ", dmy_dot),
            "Perpetual"
        );
        assert_eq!(
            format_iso_ymd_with_style("2026-13-01", dmy_dot),
            "2026-13-01"
        );
        assert_eq!(
            format_iso_ymd_with_style("2026/12/13", dmy_dot),
            "2026/12/13"
        );
    }

    #[test]
    fn test_unix_datetime_local_respects_tz_offset() {
        #[cfg(unix)]
        extern "C" {
            fn tzset();
        }

        struct TzGuard {
            _lock: std::sync::MutexGuard<'static, ()>,
            orig_tz: Option<String>,
        }

        impl TzGuard {
            fn new() -> Self {
                let lock = crate::tests::ENV_LOCK
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let orig_tz = std::env::var("TZ").ok();
                Self {
                    _lock: lock,
                    orig_tz,
                }
            }
        }

        impl Drop for TzGuard {
            fn drop(&mut self) {
                if let Some(ref val) = self.orig_tz {
                    std::env::set_var("TZ", val);
                } else {
                    std::env::remove_var("TZ");
                }
                #[cfg(unix)]
                unsafe {
                    tzset();
                }
            }
        }

        let _guard = TzGuard::new();
        let style = RegionalTimeStyle {
            date_order: DateOrder::DmyDot,
            clock: ClockCycle::H24,
        };

        assert_eq!(format_unix_datetime_local_with_style(0, style), "—");
        assert_eq!(format_unix_datetime_hms_local_with_style(0, style), "—");

        let style_us = RegionalTimeStyle {
            date_order: DateOrder::MdySlash,
            clock: ClockCycle::H12AmPm,
        };

        // 1_700_000_000 == 2023-11-14 22:13:20 UTC
        std::env::set_var("TZ", "UTC0");
        #[cfg(unix)]
        unsafe {
            tzset();
        }
        assert_eq!(
            format_unix_datetime_local_with_style(1_700_000_000, style),
            "14.11.2023 22:13"
        );
        assert_eq!(
            format_unix_datetime_hms_local_with_style(1_700_000_000, style),
            "14.11.2023 22:13:20"
        );
        assert_eq!(
            format_unix_datetime_hms_local_with_style(1_700_000_000, style_us),
            "11/14/2023 10:13:20 PM"
        );

        #[cfg(unix)]
        {
            // POSIX TZ: JST-9 means UTC+9 (east of Greenwich)
            std::env::set_var("TZ", "JST-9");
            unsafe {
                tzset();
            }
            assert_eq!(
                format_unix_datetime_local_with_style(1_700_000_000, style),
                "15.11.2023 07:13"
            );
            assert_eq!(
                format_unix_datetime_hms_local_with_style(1_700_000_000, style),
                "15.11.2023 07:13:20"
            );
        }
    }
}
