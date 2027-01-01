//! Port of `refinery.lib.inno.wizard`: the wizard of Setup as the emulator models it.
//!
//! Differences in representation:
//! - A function of the script that handles an event is a [`ScriptFunction`], the index of the
//!   function in the IFPS file (Python holds the `ifps.Function` object).
//! - Entries of the setup (`SetupComponent`, `SetupTask`, `SetupType`, `SetupRunEntry`) are the
//!   dynamic records of `crate::inno::archive::value::Rec`; the wizard holds clones. Python keys the
//!   descriptions of types by `id(entry)`; here they are keyed by the index of the type.
//! - The `Expander` generator callback is a synchronous closure.

#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case)]

use indexmap::IndexMap;

use crate::inno::archive::value::Rec;
use crate::inno::emulation::{EmulatorErrorKind, EntryField, InnoError, InnoResult};
use crate::inno::pathfunc::PathFunc;

/// A function of the script: its index in the IFPS file.
pub type ScriptFunction = usize;

/// Expands a field of an entry of the wizard's lists: the entry, the field, and its text.
pub type Expander<'a> = &'a mut dyn FnMut(&Rec, EntryField, &str) -> InnoResult<String>;

/// `SetupFlags.Fixed`.
const SETUP_FLAG_FIXED: i128 = 1;

/// The IFPS enumeration of the installer pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum PageID {
    wpWelcome = 1,
    wpLicense,
    wpPassword,
    wpInfoBefore,
    wpUserInfo,
    wpSelectDir,
    wpSelectComponents,
    wpSelectProgramGroup,
    wpSelectTasks,
    wpReady,
    wpPreparing,
    wpInstalling,
    wpInfoAfter,
    wpFinished,
}

impl PageID {
    pub const ALL: [PageID; 14] = [
        PageID::wpWelcome,
        PageID::wpLicense,
        PageID::wpPassword,
        PageID::wpInfoBefore,
        PageID::wpUserInfo,
        PageID::wpSelectDir,
        PageID::wpSelectComponents,
        PageID::wpSelectProgramGroup,
        PageID::wpSelectTasks,
        PageID::wpReady,
        PageID::wpPreparing,
        PageID::wpInstalling,
        PageID::wpInfoAfter,
        PageID::wpFinished,
    ];

    pub fn id(self) -> i64 {
        self as i64
    }

    pub fn from_id(id: i64) -> Option<PageID> {
        PageID::ALL.iter().copied().find(|p| p.id() == id)
    }
}

crate::inno::emulation::str_enum!(
    /// The events of a page.
    PageEvent { OnActivate, OnShouldSkipPage, OnNextButtonClick, OnBackButtonClick, OnCancelButtonClick }
);

crate::inno::emulation::str_enum!(
    /// The events of a control of the wizard.
    ControlEvent { OnChange }
);

/// The style of a wizard page (`IntFlag`).
pub mod PageStyle {
    pub const Normal: u32 = 0;
    pub const AlwaysSkip: u32 = 1;
    pub const NoButtons: u32 = 2;
}

/// A handler of Setup's own that a control of the wizard holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SetupHandler {
    UserInfoEditChange,
}

/// The handler of a text box: a function of the script or Setup's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChangeHandler {
    Script(ScriptFunction),
    Setup(SetupHandler),
}

/// A page of the wizard.
#[derive(Clone, Debug, PartialEq)]
pub struct WizardPage {
    pub id: i64,
    pub style: u32,
    pub handlers: IndexMap<PageEvent, ScriptFunction>,
}

impl WizardPage {
    pub fn new(id: i64, style: u32) -> WizardPage {
        WizardPage { id, style, handlers: IndexMap::new() }
    }
}

/// Delphi's `TEditCharCase`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TEditCharCase {
    ecNormal = 0,
    ecUpperCase = 1,
    ecLowerCase = 2,
}

/// A text box of the wizard.
#[derive(Clone, Debug, PartialEq)]
pub struct TextBox {
    pub name: String,
    pub stand_in: String,
    text: Option<String>,
    /// Character positions.
    pub selection_start: usize,
    pub selection_length: usize,
    pub char_case: TEditCharCase,
    pub on_change: Option<ChangeHandler>,
}

impl TextBox {
    pub fn new(name: &str, stand_in: &str, text: Option<&str>) -> TextBox {
        TextBox {
            name: name.into(),
            stand_in: stand_in.into(),
            text: text.map(String::from),
            selection_start: 0,
            selection_length: 0,
            char_case: TEditCharCase::ecNormal,
            on_change: None,
        }
    }

    pub fn known(&self) -> bool {
        self.text.is_some()
    }

    pub fn text(&self) -> &str {
        self.text.as_deref().unwrap_or(&self.stand_in)
    }

    fn cased(&self, text: &str) -> String {
        let upper = match self.char_case {
            TEditCharCase::ecNormal => return text.to_string(),
            TEditCharCase::ecUpperCase => true,
            TEditCharCase::ecLowerCase => false,
        };
        text.chars()
            .map(|c| {
                let converted: Vec<char> = if upper { c.to_uppercase().collect() } else { c.to_lowercase().collect() };
                if converted.len() == 1 {
                    converted[0]
                } else {
                    c
                }
            })
            .collect()
    }

    /// Delphi's `TControl.SetText`; the result tells whether the box notified a change.
    pub fn set_text(&mut self, text: &str) -> bool {
        if self.text.as_deref() == Some(text) {
            return false;
        }
        self.text = Some(self.cased(text));
        self.selection_start = 0;
        self.selection_length = 0;
        true
    }

    /// Delphi's `TCustomEdit.Clear`.
    pub fn clear(&mut self) {
        self.text = Some(String::new());
        self.selection_start = 0;
        self.selection_length = 0;
    }

    /// Delphi's `TEdit.CharCase`.
    pub fn set_case(&mut self, case: TEditCharCase) {
        if case == self.char_case {
            return;
        }
        self.char_case = case;
        if let Some(text) = self.text.take() {
            self.text = Some(self.cased(&text));
            self.selection_start = 0;
            self.selection_length = 0;
        }
    }

    /// Notes that Setup refused the text.
    pub fn touched(&mut self) {
        self.text = None;
    }

    /// Selects as `EM_SETSEL` does.
    pub fn select(&mut self, start: i64, end: i64) {
        let size = self.text().chars().count();
        if start == -1 {
            self.selection_start = (self.selection_start + self.selection_length).min(size);
            self.selection_length = 0;
            return;
        }
        let clamp = |v: i64| if v < 0 { size } else { (v as usize).min(size) };
        let (start, end) = (clamp(start), clamp(end));
        self.selection_start = start.min(end);
        self.selection_length = start.abs_diff(end);
    }

    pub fn selected_text(&self) -> String {
        self.text().chars().skip(self.selection_start).take(self.selection_length).collect()
    }

    /// Replaces the selection as `EM_REPLACESEL` does.
    pub fn replace_selection(&mut self, text: &str) {
        let Some(old) = self.text.as_deref() else { return };
        let old: Vec<char> = old.chars().collect();
        let start = self.selection_start;
        let text = self.cased(text);
        let head: String = old.iter().take(start).collect();
        let tail: String = old.iter().skip(start + self.selection_length).collect();
        self.text = Some(format!("{head}{text}{tail}"));
        self.selection_start = start + text.chars().count();
        self.selection_length = 0;
    }

    /// Removes the selected text as `WM_CLEAR` does.
    pub fn clear_selection(&mut self) -> bool {
        if self.selection_length == 0 {
            return false;
        }
        self.replace_selection("");
        true
    }
}

/// Stands in for Setup's main form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainForm;

/// The values that the emulator gives where Setup's own are unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandIns {
    pub folder: String,
    pub group: String,
}

impl StandIns {
    pub fn of(config: &crate::inno::config::IFPSEmulatorConfig) -> StandIns {
        StandIns { folder: config.install_to.clone(), group: config.inno_name.clone() }
    }
}

/// Stands in for a control of the wizard whose members the emulator does not model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    pub name: String,
    pub known: bool,
}

impl Control {
    pub fn new(name: &str) -> Control {
        Control { name: name.into(), known: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItemType {
    Group = 0,
    Check = 1,
    Radio = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CheckState {
    Unchecked = 0,
    Checked = 1,
    Grayed = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CheckOperation {
    Uncheck = 0,
    Check = 1,
    CheckWithChildren = 2,
}

/// An item of a check list.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckItem<T> {
    pub r#type: ItemType,
    pub level: usize,
    pub enabled: bool,
    pub internal_children: bool,
    pub follows_parent: bool,
    pub entry: Option<T>,
    pub parent: i64,
    pub run: i64,
    pub children: Vec<usize>,
    pub state: CheckState,
}

/// The check marks of a list in the wizard, as Inno Setup's `TNewCheckListBox` keeps them.
#[derive(Clone, Debug)]
pub struct CheckList<T> {
    pub name: String,
    pub require_radio_selection: bool,
    pub known: bool,
    pub items: Vec<CheckItem<T>>,
    roots: Vec<usize>,
    last_at_level: Vec<usize>,
    runs: Vec<Vec<usize>>,
    checked_in_run: Vec<i64>,
}

fn checked_state(state: CheckState) -> bool {
    state != CheckState::Unchecked
}

impl<T: Clone> CheckList<T> {
    pub fn new(name: &str, require_radio_selection: bool) -> CheckList<T> {
        CheckList {
            name: name.into(),
            require_radio_selection,
            known: true,
            items: Vec::new(),
            roots: Vec::new(),
            last_at_level: Vec::new(),
            runs: Vec::new(),
            checked_in_run: Vec::new(),
        }
    }

    /// Removes all items; whether the choices are known stays as it is.
    pub fn clear(&mut self) {
        self.items.clear();
        self.roots.clear();
        self.last_at_level.clear();
        self.runs.clear();
        self.checked_in_run.clear();
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `TNewCheckListBox.AddCheckBox`, which refuses a disabled check box below a radio button.
    pub fn add_check_box(
        &mut self,
        level: i64,
        checked: bool,
        enabled: bool,
        internal_children: bool,
        follows_parent: bool,
        entry: T,
    ) -> InnoResult<usize> {
        if !enabled && self.below_radio_button((level & 0xFF) as usize) {
            return Err(InnoError::DelphiException("Radio item cannot have disabled child items".into()));
        }
        self.add(ItemType::Check, level, checked, enabled, internal_children, follows_parent, Some(entry))
    }

    pub fn add_radio_button(&mut self, level: i64, checked: bool, enabled: bool, entry: T) -> InnoResult<usize> {
        self.add(ItemType::Radio, level, checked && enabled, enabled, false, true, Some(entry))
    }

    pub fn add_group(&mut self) -> InnoResult<usize> {
        self.add(ItemType::Group, 0, false, true, false, true, None)
    }

    fn below_radio_button(&self, level: usize) -> bool {
        let Some(last) = self.items.last() else { return false };
        let level = level.min(last.level + 1);
        if level == 0 {
            return false;
        }
        let mut k = self.last_at_level[level - 1] as i64;
        while k != -1 {
            if self.items[k as usize].r#type == ItemType::Radio {
                return true;
            }
            k = self.items[k as usize].parent;
        }
        false
    }

    fn add(
        &mut self,
        r#type: ItemType,
        level: i64,
        checked: bool,
        enabled: bool,
        internal_children: bool,
        follows_parent: bool,
        entry: Option<T>,
    ) -> InnoResult<usize> {
        let level = (level & 0xFF) as usize;
        let level = match self.items.last() {
            Some(last) => level.min(last.level + 1),
            None => 0,
        };
        let index = self.items.len();
        let parent: i64 = if level > 0 { self.last_at_level[level - 1] as i64 } else { -1 };
        let mut run: i64 = -1;
        {
            let siblings = if parent != -1 { &self.items[parent as usize].children } else { &self.roots };
            if r#type == ItemType::Radio {
                match siblings.last() {
                    Some(&last) if self.items[last].r#type == ItemType::Radio => {
                        run = self.items[last].run;
                    }
                    _ => {}
                }
            }
        }
        if r#type == ItemType::Radio {
            if run != -1 {
                self.runs[run as usize].push(index);
            } else {
                run = self.runs.len() as i64;
                self.runs.push(vec![index]);
                self.checked_in_run.push(0);
            }
        }
        if parent != -1 {
            self.items[parent as usize].children.push(index);
        } else {
            self.roots.push(index);
        }
        self.last_at_level.truncate(level);
        self.last_at_level.push(index);
        self.items.push(CheckItem {
            r#type,
            level,
            enabled,
            internal_children,
            follows_parent,
            entry,
            parent,
            run,
            children: Vec::new(),
            state: CheckState::Unchecked,
        });
        let mut checked = checked;
        if r#type == ItemType::Radio
            && !checked
            && enabled
            && (if parent == -1 {
                self.require_radio_selection
            } else {
                self.items[parent as usize].state != CheckState::Unchecked
            })
            && !self.has_checked_sibling(index)
        {
            checked = true;
        }
        self.set_checked(index as i64, checked)?;
        Ok(index)
    }

    /// The item with the given index; an index past the list fails as Delphi's `TList` fails.
    pub fn item(&self, index: i64) -> InnoResult<&CheckItem<T>> {
        let count = self.items.len() as i64;
        if !(0..count).contains(&index) {
            return Err(InnoError::DelphiException(format!(
                "List index out of bounds ({index}).  TList range is 0..{}",
                count - 1
            )));
        }
        Ok(&self.items[index as usize])
    }

    pub fn checked(&self, index: i64) -> InnoResult<bool> {
        if !self.known {
            return Ok(true);
        }
        Ok(checked_state(self.item(index)?.state))
    }

    pub fn enabled(&self, index: i64) -> InnoResult<bool> {
        if !self.known {
            return Ok(true);
        }
        Ok(self.item(index)?.enabled)
    }

    pub fn state(&self, index: i64) -> InnoResult<CheckState> {
        if !self.known {
            return Ok(CheckState::Checked);
        }
        Ok(self.item(index)?.state)
    }

    /// The entries of the checked items, in the order of the list.
    pub fn entries(&self) -> Vec<&T> {
        self.items
            .iter()
            .filter(|i| !self.known || checked_state(i.state))
            .filter_map(|i| i.entry.as_ref())
            .collect()
    }

    /// The entries of the items that are not checked.
    pub fn unchecked_entries(&self) -> Vec<&T> {
        self.items
            .iter()
            .filter(|i| self.known && i.state == CheckState::Unchecked)
            .filter_map(|i| i.entry.as_ref())
            .collect()
    }

    fn set_state(&mut self, index: usize, state: CheckState) -> bool {
        let item = &mut self.items[index];
        if item.state == state {
            return false;
        }
        if item.run != -1 {
            let was = checked_state(item.state) as i64;
            let now = checked_state(state) as i64;
            self.checked_in_run[item.run as usize] += now - was;
        }
        item.state = state;
        true
    }

    fn has_checked_sibling(&self, index: usize) -> bool {
        let item = &self.items[index];
        if item.run == -1 {
            return false;
        }
        self.checked_in_run[item.run as usize] > checked_state(item.state) as i64
    }

    fn checked_sibling(&self, index: usize) -> Option<usize> {
        if !self.has_checked_sibling(index) {
            return None;
        }
        let run = &self.runs[self.items[index].run as usize];
        let position = run.iter().position(|&k| k == index)?;
        for &k in run[..position].iter().rev() {
            if checked_state(self.items[k].state) {
                return Some(k);
            }
        }
        run[position + 1..].iter().copied().find(|&k| checked_state(self.items[k].state))
    }

    fn calculated_state(&self, index: usize, check: bool) -> CheckState {
        let mut has_checked = false;
        let mut has_unchecked = false;
        for &k in &self.items[index].children {
            let child = &self.items[k];
            if child.r#type == ItemType::Group {
                continue;
            }
            match child.state {
                CheckState::Unchecked => {
                    if child.r#type != ItemType::Radio || !self.has_checked_sibling(k) {
                        has_unchecked = true;
                    }
                }
                CheckState::Checked => has_checked = true,
                CheckState::Grayed => {
                    has_checked = true;
                    has_unchecked = true;
                }
            }
        }
        let item = &self.items[index];
        let mut check = check;
        if has_unchecked && !has_checked && item.r#type == ItemType::Check && !item.internal_children {
            check = false;
        }
        if !check && !has_checked {
            return CheckState::Unchecked;
        }
        if has_unchecked && item.r#type == ItemType::Check {
            return CheckState::Grayed;
        }
        CheckState::Checked
    }

    fn recursive_check(&mut self, index: usize, operation: CheckOperation) -> bool {
        let check = operation != CheckOperation::Uncheck;
        let mut changed = false;
        let mut stack: Vec<(usize, usize)> = vec![(index, 0)];
        while let Some((current, mut position)) = stack.pop() {
            let mut descended = false;
            while position < self.items[current].children.len() {
                let k = self.items[current].children[position];
                position += 1;
                let child = &self.items[k];
                if !child.enabled {
                    continue;
                }
                if !(operation == CheckOperation::Uncheck
                    || operation == CheckOperation::CheckWithChildren && child.follows_parent
                    || child.r#type == ItemType::Radio)
                {
                    continue;
                }
                if operation == CheckOperation::Uncheck || child.r#type != ItemType::Radio || !self.has_checked_sibling(k) {
                    stack.push((current, position));
                    stack.push((k, 0));
                    descended = true;
                    break;
                }
            }
            if !descended {
                let state = self.calculated_state(current, check);
                if self.set_state(current, state) {
                    changed = true;
                }
            }
        }
        changed
    }

    fn uncheck_siblings(&mut self, index: usize) -> InnoResult<()> {
        while let Some(k) = self.checked_sibling(index) {
            self.recursive_check(k, CheckOperation::Uncheck);
            if checked_state(self.items[k].state) {
                return Err(InnoError::emulator(
                    EmulatorErrorKind::EmulatorEndless,
                    "Setup never ends unchecking a radio button whose disabled child stays checked.",
                ));
            }
        }
        Ok(())
    }

    fn ensure_radio_selection(&mut self, index: usize) {
        let children = self.items[index].children.clone();
        for k in children {
            let child = &self.items[k];
            if child.r#type == ItemType::Radio
                && child.enabled
                && child.state != CheckState::Checked
                && !self.has_checked_sibling(k)
            {
                self.recursive_check(k, CheckOperation::Check);
            }
        }
    }

    fn update_parents(&mut self, index: usize) -> InnoResult<()> {
        let mut k = index;
        loop {
            let child_checked = checked_state(self.items[k].state);
            let parent = self.items[k].parent;
            if parent == -1 {
                break;
            }
            k = parent as usize;
            if child_checked {
                self.ensure_radio_selection(k);
            }
            let state = self.calculated_state(k, checked_state(self.items[k].state));
            if state != CheckState::Unchecked && self.items[k].r#type == ItemType::Radio {
                self.uncheck_siblings(k)?;
            }
            self.set_state(k, state);
        }
        Ok(())
    }

    /// `TNewCheckListBox.CheckItem`; the result tells whether the item or a child changed.
    pub fn check(&mut self, index: i64, operation: CheckOperation) -> InnoResult<bool> {
        if !self.known && !(0..self.items.len() as i64).contains(&index) {
            return Ok(true);
        }
        if self.item(index)?.r#type == ItemType::Radio {
            if operation == CheckOperation::Uncheck {
                return Ok(false);
            }
            self.uncheck_siblings(index as usize)?;
        }
        let changed = self.recursive_check(index as usize, operation);
        self.update_parents(index as usize)?;
        Ok(changed)
    }

    /// `TNewCheckListBox.Checked`.
    pub fn set_checked(&mut self, index: i64, checked: bool) -> InnoResult<()> {
        self.check(index, if checked { CheckOperation::Check } else { CheckOperation::Uncheck })?;
        Ok(())
    }
}

/// Delphi's `CompareText`: letters from A to Z without case, any other character as it is.
pub fn same_text(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Delphi's `RemoveAccelChar`.
pub fn without_accelerators(text: &str) -> String {
    text.split("&&").map(|part| part.replace('&', "")).collect::<Vec<_>>().join("&")
}

/// Setup's `SetStringsFromCommaString`.
pub fn comma_strings(text: &str) -> Vec<String> {
    let text: Vec<char> = text.split('\0').next().unwrap_or("").chars().collect();
    let mut names = Vec::new();
    let end = text.len();
    let mut cursor = 0;
    while cursor < end && text[cursor] <= ' ' {
        cursor += 1;
    }
    if cursor >= end {
        return names;
    }
    loop {
        if text[cursor] == '"' {
            cursor += 1;
            let mut name = String::new();
            while cursor < end {
                if text[cursor] == '"' {
                    cursor += 1;
                    if cursor >= end || text[cursor] != '"' {
                        break;
                    }
                }
                name.push(text[cursor]);
                cursor += 1;
            }
            names.push(name);
        } else {
            let start = cursor;
            while cursor < end && text[cursor] > ' ' && text[cursor] != ',' {
                cursor += 1;
            }
            names.push(text[start..cursor].iter().collect());
        }
        while cursor < end && text[cursor] <= ' ' {
            cursor += 1;
        }
        if cursor >= end {
            return names;
        }
        if text[cursor] == ',' {
            cursor += 1;
            while cursor < end && text[cursor] <= ' ' {
                cursor += 1;
            }
            if cursor >= end {
                names.push(String::new());
                return names;
            }
        }
    }
}

/// Setup's `StringsToCommaString`.
pub fn comma_text(names: &[String]) -> String {
    if names.len() == 1 && names[0].is_empty() {
        return "\"\"".into();
    }
    names
        .iter()
        .map(|name| {
            if name.chars().any(|c| c <= ' ' || c == ',' || c == '"') {
                format!("\"{}\"", name.replace('"', "\"\""))
            } else {
                name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Setup's `ListContains`.
pub fn list_contains<S: AsRef<str>>(names: &[S], name: &str) -> bool {
    names.iter().any(|entry| same_text(entry.as_ref(), name))
}

/// The names of the components and of the tasks that Setup reads from the wizard; `None` when
/// the emulator does not know them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub components: Option<Vec<String>>,
    pub tasks: Option<Vec<String>>,
}

fn rec_str(entry: &Rec, name: &str) -> String {
    entry.str(name).unwrap_or_default().to_string()
}

/// The controls of the wizard that hold choices, for `WizardForm::touched`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChoiceControl {
    TypesCombo,
    NoIconsCheck,
    ComponentsList,
    TasksList,
    RunList,
}

/// Stands in for the wizard form of a setup.
#[derive(Clone)]
pub struct WizardForm {
    pub walked: bool,
    pub created: bool,
    pub main: Option<MainForm>,
    pub pages: Vec<i64>,
    pub page_objects: IndexMap<i64, WizardPage>,
    pub current: i64,
    pub visible: bool,
    pub done: bool,
    pub password_entered: bool,
    pub stand_ins: StandIns,
    pub password_box: TextBox,
    pub dir_edit: TextBox,
    pub group_edit: TextBox,
    pub user_info_name_edit: TextBox,
    pub user_info_org_edit: TextBox,
    pub user_info_serial_edit: TextBox,
    pub serial_accepted: bool,
    pub folder: String,
    pub group: String,
    pub uninstaller: String,
    pub user_info_name: String,
    pub user_info_org: String,
    pub user_info_serial: String,
    pub needs_restart: bool,
    pub types: Vec<Rec>,
    /// The descriptions of types as Setup holds them, by the index of the type in `types`.
    pub type_descriptions: IndexMap<usize, String>,
    pub type_index: i64,
    pub types_combo: Control,
    pub no_icons_check: Control,
    pub no_icons: bool,
    pub components: CheckList<Rec>,
    pub tasks: CheckList<Rec>,
    pub run_list: CheckList<(usize, Rec)>,
    pub last_id: i64,
}

impl WizardForm {
    pub fn new(stand_ins: StandIns, walked: bool, entries_known: bool, uninstallable: bool) -> WizardForm {
        let (folder, group, user): (Option<&str>, Option<&str>, Option<&str>) = if walked {
            (Some(""), Some(""), Some(""))
        } else {
            (Some(stand_ins.folder.as_str()), Some(stand_ins.group.as_str()), None)
        };
        let mut form = WizardForm {
            walked,
            created: !walked,
            main: if walked { None } else { Some(MainForm) },
            pages: PageID::ALL.iter().map(|p| p.id()).collect(),
            page_objects: IndexMap::new(),
            current: 0,
            visible: false,
            done: false,
            password_entered: false,
            password_box: TextBox::new("PasswordEdit", "WizardForm.PasswordEdit.Text", Some("")),
            dir_edit: TextBox::new("DirEdit", &stand_ins.folder, folder),
            group_edit: TextBox::new("GroupEdit", &stand_ins.group, group),
            user_info_name_edit: TextBox::new("UserInfoNameEdit", "{userinfoname}", user),
            user_info_org_edit: TextBox::new("UserInfoOrgEdit", "{userinfoorg}", user),
            user_info_serial_edit: TextBox::new("UserInfoSerialEdit", "{userinfoserial}", user),
            serial_accepted: true,
            folder: String::new(),
            group: String::new(),
            uninstaller: String::new(),
            user_info_name: String::new(),
            user_info_org: String::new(),
            user_info_serial: String::new(),
            needs_restart: false,
            types: Vec::new(),
            type_descriptions: IndexMap::new(),
            type_index: -1,
            types_combo: Control::new("TypesCombo"),
            no_icons_check: Control::new("NoIconsCheck"),
            no_icons: false,
            components: CheckList::new("ComponentsList", true),
            tasks: CheckList::new("TasksList", true),
            run_list: CheckList::new("RunList", false),
            last_id: 99,
            stand_ins,
        };
        if !walked {
            form.folder = form.stand_ins.folder.clone();
            form.group = form.stand_ins.group.clone();
            form.user_info_name = "{userinfoname}".into();
            form.user_info_org = "{userinfoorg}".into();
            form.user_info_serial = "{userinfoserial}".into();
            form.uninstaller = if uninstallable {
                format!("{}unins000.exe", PathFunc::add_backslash(&form.stand_ins.folder))
            } else {
                String::new()
            };
        }
        if !walked || !entries_known {
            form.components.known = false;
            form.tasks.known = false;
            form.run_list.known = false;
            form.types_combo.known = false;
            form.no_icons_check.known = false;
        }
        form
    }

    /// `WizardForm(stand_ins, uninstallable=...)` with the other defaults.
    pub fn unwalked(stand_ins: StandIns, uninstallable: bool) -> WizardForm {
        WizardForm::new(stand_ins, false, true, uninstallable)
    }

    pub fn text_boxes(&self) -> [&TextBox; 6] {
        [
            &self.dir_edit,
            &self.group_edit,
            &self.user_info_name_edit,
            &self.user_info_org_edit,
            &self.user_info_serial_edit,
            &self.password_box,
        ]
    }

    /// Setup's `PageFromID`.
    pub fn page(&mut self, id: i64) -> InnoResult<&mut WizardPage> {
        if !self.page_objects.contains_key(&id) {
            if !self.pages.contains(&id) {
                return Err(InnoError::internal(format!("Could not find page with ID {id}")));
            }
            self.page_objects.insert(id, WizardPage::new(id, PageStyle::Normal));
        }
        Ok(self.page_objects.get_mut(&id).unwrap())
    }

    /// Setup's `PageIndexFromID`.
    pub fn page_index(&self, id: i64) -> InnoResult<usize> {
        self.pages
            .iter()
            .position(|&p| p == id)
            .ok_or_else(|| InnoError::internal(format!("Could not find page with ID {id}")))
    }

    /// Raises Setup's error for a function that reaches the form before Setup created it.
    pub fn require(&self) -> InnoResult<()> {
        if !self.created {
            return Err(InnoError::internal("An attempt was made to access WizardForm before it has been created"));
        }
        Ok(())
    }

    /// Notes that the script used a member of a control that the emulator does not model.
    pub fn touched(&mut self, control: ChoiceControl) -> bool {
        match control {
            ChoiceControl::TypesCombo => {
                self.types_combo.known = false;
                self.components.known = false;
            }
            ChoiceControl::NoIconsCheck => self.no_icons_check.known = false,
            ChoiceControl::ComponentsList => self.components.known = false,
            ChoiceControl::TasksList => self.tasks.known = false,
            ChoiceControl::RunList => self.run_list.known = false,
        }
        true
    }

    /// `TWizardForm.AddPage`.
    pub fn add_page(&mut self, after: i64, style: u32) -> InnoResult<&mut WizardPage> {
        let index = if after == -1 {
            self.pages.len()
        } else if let Some(k) = self.pages.iter().position(|&p| p == after) {
            k + 1
        } else {
            return Err(InnoError::internal(format!("Could not find page with ID {after}")));
        };
        self.last_id += 1;
        let page = WizardPage::new(self.last_id, style);
        self.pages.insert(index, page.id);
        let id = page.id;
        self.page_objects.insert(id, page);
        Ok(self.page_objects.get_mut(&id).unwrap())
    }

    /// The description of the type with the given index, as Setup holds it.
    pub fn type_description(&self, index: usize) -> String {
        match self.type_descriptions.get(&index) {
            Some(d) => d.clone(),
            None => self.types.get(index).map(|t| rec_str(t, "Description")).unwrap_or_default(),
        }
    }

    /// The selected setup type; none when the emulator does not know it.
    pub fn setup_type(&self) -> Option<&Rec> {
        if self.types_combo.known && self.type_index >= 0 {
            return self.types.get(self.type_index as usize);
        }
        None
    }

    pub fn icons_off(&self) -> bool {
        self.no_icons_check.known && self.no_icons
    }

    /// The names that Setup's `GetComponents` and `GetTasks` read.
    pub fn selection(&self) -> Selection {
        let names = |list: &CheckList<Rec>| {
            if list.known {
                Some(list.entries().iter().map(|e| rec_str(e, "Name")).collect())
            } else {
                None
            }
        };
        Selection { components: names(&self.components), tasks: names(&self.tasks) }
    }

    /// Setup's `GetSelectedComponents`.
    pub fn selected_components(&self, descriptions: bool, indent: bool, expand: Expander) -> InnoResult<Vec<String>> {
        let mut texts = Vec::new();
        for entry in self.components.entries() {
            if !descriptions {
                texts.push(rec_str(entry, "Name"));
                continue;
            }
            let mut text = expand(entry, EntryField::Description, &rec_str(entry, "Description"))?;
            if indent {
                text = format!("{}{text}", " ".repeat(3 * entry.int("Level") as usize));
            }
            texts.push(text);
        }
        Ok(texts)
    }

    /// Setup's `GetSelectedTasks`.
    pub fn selected_tasks(&self, descriptions: bool, indent: bool, groups: bool, expand: Expander) -> InnoResult<Vec<String>> {
        let mut texts = Vec::new();
        let mut last_group = String::new();
        for entry in self.tasks.entries() {
            let mut level = entry.int("Level") as usize;
            if groups {
                let group = expand(entry, EntryField::GroupDescription, &rec_str(entry, "GroupDescription"))?;
                if entry.int("Level") == 0 && group != last_group {
                    if !group.is_empty() {
                        texts.push(without_accelerators(&group));
                    }
                    last_group = group;
                }
                if !last_group.is_empty() {
                    level += 1;
                }
            }
            if !descriptions {
                texts.push(rec_str(entry, "Name"));
                continue;
            }
            let mut text = without_accelerators(&expand(entry, EntryField::Description, &rec_str(entry, "Description"))?);
            if indent {
                text = format!("{}{text}", " ".repeat(3 * level));
            }
            texts.push(text);
        }
        Ok(texts)
    }

    /// `TWizardForm.SelectComponentsFromType`.
    pub fn select_components_from_type(&mut self, type_name: &str, only_fixed: bool) -> InnoResult<()> {
        for index in 0..self.components.items.len() {
            let Some(component) = &self.components.items[index].entry else { continue };
            if only_fixed && component.int("Flags") & SETUP_FLAG_FIXED == 0 {
                continue;
            }
            let checked = list_contains(&comma_strings(&rec_str(component, "Types")), type_name);
            self.components.set_checked(index as i64, checked)?;
        }
        Ok(())
    }

    /// `TWizardForm.SelectComponents`.
    pub fn select_components<S: AsRef<str>>(&mut self, select: &[S], deselect: &[S], keep_fixed: bool) -> InnoResult<()> {
        for index in 0..self.components.items.len() {
            let Some(component) = &self.components.items[index].entry else { continue };
            if keep_fixed && component.int("Flags") & SETUP_FLAG_FIXED != 0 {
                continue;
            }
            let name = rec_str(component, "Name");
            let k = index as i64;
            if list_contains(select, &format!("*{name}")) {
                self.components.check(k, CheckOperation::CheckWithChildren)?;
            } else if list_contains(select, &name) {
                self.components.set_checked(k, true)?;
            } else if list_contains(select, &format!("!{name}")) || list_contains(deselect, &name) {
                self.components.set_checked(k, false)?;
            }
        }
        Ok(())
    }

    /// `TWizardForm.SelectTasks`.
    pub fn select_tasks<S: AsRef<str>>(&mut self, select: &[S], deselect: &[S]) -> InnoResult<()> {
        for index in 0..self.tasks.items.len() {
            let Some(task) = &self.tasks.items[index].entry else { continue };
            let name = rec_str(task, "Name");
            let k = index as i64;
            if list_contains(select, &name) {
                self.tasks.set_checked(k, true)?;
            } else if list_contains(select, &format!("!{name}")) || list_contains(deselect, &name) {
                self.tasks.set_checked(k, false)?;
            }
        }
        Ok(())
    }

    /// Takes the texts of the boxes of the user information as Setup's values.
    pub fn take_user_info(&mut self) {
        self.user_info_name = self.user_info_name_edit.text().to_string();
        self.user_info_org = self.user_info_org_edit.text().to_string();
        self.user_info_serial = self.user_info_serial_edit.text().to_string();
    }
}
