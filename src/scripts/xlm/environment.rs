//! Port of `environment.py`: the fixed answers of the emulated Excel installation.

use super::values::XlmData;

const WORKSPACE: &[(i64, &str)] = &[
    (1, "Windows (64-bit) NT :.00"),
    (2, "16"),
    (3, "0"),
    (4, "FALSE"),
    (5, "TRUE"),
    (6, "TRUE"),
    (7, "TRUE"),
    (8, "TRUE"),
    (9, "/"),
    (10, "0"),
    (11, "-5"),
    (12, "-6"),
    (13, "1016.25"),
    (14, "480"),
    (15, "3"),
    (18, "TRUE"),
    (19, "TRUE"),
    (21, "TRUE"),
    (22, "0"),
    (23, r"C:\Users\user\AppData\Roaming\Microsoft\Excel\XLSTART"),
    (25, "FALSE"),
    (26, "Windows User"),
    (28, "1"),
    (29, "FALSE"),
    (31, "FALSE"),
    (32, r"C:\Program Files\Microsoft Office\Office16"),
    (33, "Worksheet"),
    (35, "FALSE"),
    (36, "TRUE"),
    (37, "1"),
    (38, "1"),
    (40, "TRUE"),
    (42, "TRUE"),
    (43, "TRUE"),
    (45, "FALSE"),
    (46, "TRUE"),
    (48, r"C:\Program Files\Microsoft Office\Office16\LIBRARY"),
    (50, "FALSE"),
    (51, "FALSE"),
    (52, "FALSE"),
    (54, "TRUE"),
    (55, "TRUE"),
    (56, "Calibri"),
    (57, "11"),
    (58, "TRUE"),
    (59, "FALSE"),
    (60, "FALSE"),
    (61, "4"),
    (63, "1"),
    (64, "TRUE"),
    (65, "TRUE"),
    (66, "1"),
    (67, r"C:\Users\user\Documents"),
    (68, "TRUE"),
    (69, "TRUE"),
    (70, "FALSE"),
    (71, "FALSE"),
    (72, "TRUE"),
];

enum W {
    S(&'static str),
    I(i64),
}

const WINDOW: &[(i64, W)] = &[
    (1, W::S("[Book1]Sheet1")),
    (2, W::I(1)),
    (3, W::I(0)),
    (4, W::I(0)),
    (5, W::I(800)),
    (6, W::I(600)),
    (7, W::S("FALSE")),
    (8, W::S("TRUE")),
    (9, W::S("TRUE")),
    (10, W::S("TRUE")),
    (11, W::S("TRUE")),
    (12, W::I(0)),
    (13, W::I(1)),
    (14, W::S("FALSE")),
    (15, W::S("FALSE")),
    (16, W::S("FALSE")),
    (17, W::I(1)),
    (18, W::S("FALSE")),
    (19, W::S("FALSE")),
    (20, W::S("TRUE")),
    (21, W::S("FALSE")),
    (22, W::S("FALSE")),
    (23, W::I(3)),
    (24, W::S("FALSE")),
    (25, W::I(100)),
    (26, W::S("TRUE")),
    (27, W::S("TRUE")),
    (28, W::I(0)),
    (29, W::S("TRUE")),
    (30, W::S("[Book1]Sheet1")),
    (31, W::S("window.xls")),
];

/// `XlmEnvironment`.
#[derive(Clone, Debug, Default)]
pub struct XlmEnvironment;

impl XlmEnvironment {
    pub fn workspace(&self, number: i64) -> Option<&'static str> {
        WORKSPACE.iter().find(|(k, _)| *k == number).map(|(_, v)| *v)
    }

    pub fn window(&self, number: i64) -> Option<XlmData> {
        WINDOW.iter().find(|(k, _)| *k == number).map(|(_, v)| match v {
            W::S(s) => XlmData::Str(s.to_string()),
            W::I(i) => XlmData::int(*i),
        })
    }

    pub fn window_value(&self, number: i64, workbook_name: &str, sheet_name: &str) -> Option<XlmData> {
        if number == 1 || number == 30 {
            return Some(XlmData::Str(format!("[{}]{}", workbook_name, sheet_name)));
        }
        self.window(number)
    }

    pub fn document(&self, number: i64, workbook_name: &str, sheet_name: &str) -> Option<String> {
        match number {
            76 => Some(format!("[{}]{}", workbook_name, sheet_name)),
            88 => Some(workbook_name.to_string()),
            _ => None,
        }
    }

    pub fn cell_info(&self, _sheet: &str, _row: i64, _col: i64, _number: i64) -> Option<String> {
        None
    }
}
