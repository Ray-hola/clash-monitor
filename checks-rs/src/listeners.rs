//! Cache only parsed listener fields. Every check still validates the live proxy graph.
use crate::net::Result;
use serde::de::{self, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex},
};

const LIMIT: u64 = 2 * 1024 * 1024;
const MAX_EVENTS: usize = 250_000;
const MAX_DEPTH: usize = 32;
const MAX_TOTAL_NODES: usize = 250_000;
const MAX_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
const MAX_ANCHORS: usize = 512;
const MAX_VERGE_ALIASES_EXPANDED: usize = 1_024;
const MAX_ALIAS_DEPTH: usize = 4;
const MAX_DOCUMENTS: usize = 1;

const CHANGED: &str = "检测期间 Clash 专用入口配置发生变化";
const UNREADABLE: &str = "无法读取 Clash 入口配置";
const INVALID_YAML: &str = "Clash 入口配置格式无效";
static CACHE: Mutex<Option<Arc<Snapshot>>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParseBudget {
    pub max_input_bytes: usize,
    pub max_events: usize,
    pub max_depth: usize,
    pub max_total_nodes: usize,
    pub max_expanded_bytes: usize,
    pub max_anchors: usize,
    pub max_aliases_expanded: usize,
    pub max_alias_depth: usize,
    pub max_documents: usize,
}

impl ParseBudget {
    pub const fn external_verge() -> Self {
        Self {
            max_input_bytes: LIMIT as usize,
            max_events: MAX_EVENTS,
            max_depth: MAX_DEPTH,
            max_total_nodes: MAX_TOTAL_NODES,
            max_expanded_bytes: MAX_EXPANDED_BYTES,
            max_anchors: MAX_ANCHORS,
            max_aliases_expanded: MAX_VERGE_ALIASES_EXPANDED,
            max_alias_depth: MAX_ALIAS_DEPTH,
            max_documents: MAX_DOCUMENTS,
        }
    }

    pub const fn managed_json() -> Self {
        Self {
            max_input_bytes: LIMIT as usize,
            max_events: MAX_EVENTS,
            max_depth: MAX_DEPTH,
            max_total_nodes: MAX_TOTAL_NODES,
            max_expanded_bytes: MAX_EXPANDED_BYTES,
            max_anchors: 0,
            max_aliases_expanded: 0,
            max_alias_depth: 0,
            max_documents: MAX_DOCUMENTS,
        }
    }
}

#[derive(Debug, Clone)]
struct AnchorScope {
    id: usize,
    flow_depth: usize,
    scope_indent: usize,
    is_seq_item: bool,
    started_in_flow: bool,
    on_def_line: bool,
    has_content: bool,
    saw_inline_content: bool,
    entered_nested_flow: bool,
    start_pos: usize,
    start_events: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorVisit {
    Visiting,
    Visited {
        depth: usize,
        calls: usize,
        expanded_bytes: usize,
        expanded_events: usize,
    },
}

fn is_yaml_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_yaml_eol(b: u8) -> bool {
    b == b'\n' || b == b'\r'
}

fn is_anchor_char(b: u8) -> bool {
    !is_yaml_ws(b) && !is_yaml_eol(b) && !matches!(b, b'[' | b']' | b'{' | b'}' | b',')
}

fn is_doc_marker_boundary(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || is_yaml_ws(bytes[idx]) || is_yaml_eol(bytes[idx])
}

fn parse_block_scalar_header(bytes: &[u8], pos: usize) -> Option<(Option<usize>, usize)> {
    let mut i = pos + 1;
    let mut explicit_indent: Option<usize> = None;
    let mut saw_chomp = false;
    while i < bytes.len() {
        match bytes[i] {
            b'+' | b'-' if !saw_chomp => {
                saw_chomp = true;
                i += 1;
            }
            b'1'..=b'9' if explicit_indent.is_none() => {
                explicit_indent = Some((bytes[i] - b'0') as usize);
                i += 1;
            }
            _ => break,
        }
    }
    while i < bytes.len() && is_yaml_ws(bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'#' {
        while i < bytes.len() && !is_yaml_eol(bytes[i]) {
            i += 1;
        }
    }
    if i >= bytes.len() {
        return Some((explicit_indent, i));
    }
    if bytes[i] == b'\r' {
        i += 1;
        if i < bytes.len() && bytes[i] == b'\n' {
            i += 1;
        }
        return Some((explicit_indent, i));
    }
    if bytes[i] == b'\n' {
        return Some((explicit_indent, i + 1));
    }
    None
}

fn close_anchor_scope(
    scope: AnchorScope,
    end_pos: usize,
    end_events: usize,
    anchor_own_bytes: &mut [usize],
    anchor_own_events: &mut [usize],
) {
    anchor_own_bytes[scope.id] = end_pos.saturating_sub(scope.start_pos).max(1);
    anchor_own_events[scope.id] = end_events.saturating_sub(scope.start_events).max(1);
}

fn prescan_yaml<'a>(bytes: &'a [u8], budget: &ParseBudget) -> Result<&'a [u8]> {
    if bytes.len() > budget.max_input_bytes {
        return Err("Clash 配置过大".into());
    }
    if budget.max_documents == 0 {
        return Err("Clash 入口配置禁止多文档".into());
    }
    // Reject UTF-32 BE/LE and UTF-16 LE/BE BOMs immediately.
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
    {
        return Err("Clash 入口配置编码无效".into());
    }
    // Strip optional single leading UTF-8 BOM so pre-scanner and parser see identical bytes.
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if slice.contains(&0) {
        return Err("Clash 入口配置包含非法空字节".into());
    }
    let text = std::str::from_utf8(slice).map_err(|_| "Clash 入口配置不是有效 UTF-8")?;
    // Reject any second / interior UTF-8 BOM (`U+FEFF`), which `unsafe-libyaml`
    // strips at column 0 of any line and would otherwise desync lexical scanning.
    if text.contains('\u{FEFF}') {
        return Err("Clash 入口配置编码无效".into());
    }
    // Reject Unicode line-break characters (`NEL U+0085`, `LS U+2028`, `PS U+2029`)
    // that `unsafe-libyaml` treats as EOL (closing comment-bypass differentials).
    if text
        .chars()
        .any(|c| matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(INVALID_YAML.into());
    }
    prescan_yaml_tokens(text.as_bytes(), budget)?;
    Ok(slice)
}

fn prescan_yaml_tokens(bytes: &[u8], budget: &ParseBudget) -> Result<()> {
    let len = bytes.len();
    let mut i = 0usize;
    let mut flow_depth = 0usize;
    let mut doc_start_markers = 0usize;
    let mut saw_doc_end_marker = false;
    let mut saw_doc_content = false;
    let mut event_count = 0usize;

    let mut anchor_names: BTreeMap<String, usize> = BTreeMap::new();
    let mut anchor_edges: Vec<Vec<usize>> = Vec::new();
    let mut anchor_own_bytes: Vec<usize> = Vec::new();
    let mut anchor_own_events: Vec<usize> = Vec::new();
    let mut root_aliases: Vec<usize> = Vec::new();
    let mut anchor_stack: Vec<AnchorScope> = Vec::new();
    let mut total_raw_aliases = 0usize;

    let mut line_start = true;
    let mut line_byte_start = 0usize;
    let mut line_indent = 0usize;
    let mut current_entry_indent = 0usize;
    let mut current_is_seq_item = false;
    let mut at_token_start = true;
    let mut just_closed_json_token = false;

    let charge_event = |count: &mut usize| -> Result<()> {
        *count += 1;
        if *count > budget.max_events {
            return Err("Clash 入口配置节点数量超出上限".into());
        }
        Ok(())
    };

    while i < len {
        if line_start {
            line_start = false;
            line_byte_start = i;
            current_is_seq_item = false;

            let indent_start = i;
            while i < len && bytes[i] == b' ' {
                i += 1;
            }
            line_indent = i - indent_start;
            current_entry_indent = line_indent;

            if i >= len || is_yaml_eol(bytes[i]) {
                if i < len && bytes[i] == b'\r' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
                line_start = true;
                at_token_start = true;
                continue;
            }
            if bytes[i] == b'#' {
                while i < len && !is_yaml_eol(bytes[i]) {
                    i += 1;
                }
                continue;
            }

            if line_indent == 0 && flow_depth == 0 {
                if bytes[i] == b'%' {
                    let dir_start = i;
                    while i < len && !is_yaml_ws(bytes[i]) && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    let directive = std::str::from_utf8(&bytes[dir_start..i]).unwrap_or("%");
                    if directive == "%TAG" {
                        return Err("Clash 入口配置禁止自定义 YAML 标签".into());
                    }
                    while i < len && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    continue;
                }
                if i + 3 <= len
                    && &bytes[i..i + 3] == b"---"
                    && is_doc_marker_boundary(bytes, i + 3)
                {
                    doc_start_markers += 1;
                    if doc_start_markers > budget.max_documents || saw_doc_content {
                        return Err("Clash 入口配置禁止多文档".into());
                    }
                    saw_doc_end_marker = false;
                    while let Some(scope) = anchor_stack.pop() {
                        close_anchor_scope(
                            scope,
                            indent_start,
                            event_count,
                            &mut anchor_own_bytes,
                            &mut anchor_own_events,
                        );
                    }
                    i += 3;
                    at_token_start = true;
                    continue;
                }
                if i + 3 <= len
                    && &bytes[i..i + 3] == b"..."
                    && is_doc_marker_boundary(bytes, i + 3)
                {
                    saw_doc_end_marker = true;
                    while let Some(scope) = anchor_stack.pop() {
                        close_anchor_scope(
                            scope,
                            indent_start,
                            event_count,
                            &mut anchor_own_bytes,
                            &mut anchor_own_events,
                        );
                    }
                    i += 3;
                    while i < len && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    continue;
                }
            }

            if saw_doc_end_marker {
                return Err("Clash 入口配置禁止多文档".into());
            }

            if flow_depth == 0 {
                let starts_block_seq = bytes[i] == b'-'
                    && (i + 1 >= len || is_yaml_ws(bytes[i + 1]) || is_yaml_eol(bytes[i + 1]));
                while let Some(top) = anchor_stack.last() {
                    if top.started_in_flow || top.entered_nested_flow {
                        break;
                    }
                    let should_pop = if line_indent < top.scope_indent {
                        true
                    } else if line_indent == top.scope_indent {
                        top.is_seq_item || !starts_block_seq
                    } else {
                        false
                    };
                    if should_pop {
                        let scope = anchor_stack.pop().unwrap();
                        close_anchor_scope(
                            scope,
                            indent_start,
                            event_count,
                            &mut anchor_own_bytes,
                            &mut anchor_own_events,
                        );
                    } else {
                        break;
                    }
                }
            }

            at_token_start = true;
        }

        let b = bytes[i];

        if is_yaml_eol(b) {
            if flow_depth == 0 {
                while let Some(top) = anchor_stack.last() {
                    if !top.started_in_flow && !top.entered_nested_flow && top.saw_inline_content {
                        let scope = anchor_stack.pop().unwrap();
                        close_anchor_scope(
                            scope,
                            i,
                            event_count,
                            &mut anchor_own_bytes,
                            &mut anchor_own_events,
                        );
                    } else {
                        break;
                    }
                }
                for scope in &mut anchor_stack {
                    scope.on_def_line = false;
                }
            }
            if b == b'\r' {
                i += 1;
                if i < len && bytes[i] == b'\n' {
                    i += 1;
                }
            } else {
                i += 1;
            }
            line_start = true;
            at_token_start = true;
            just_closed_json_token = false;
            continue;
        }

        if is_yaml_ws(b) {
            i += 1;
            // Inside an active plain scalar (e.g., `name: Node *2`, `name: Fast !VIP`,
            // `name: HK &TW`, `name: foo "bar"`), whitespace does NOT start a new YAML token.
            continue;
        }

        if b == b'#' && (i == 0 || is_yaml_ws(bytes[i - 1]) || is_yaml_eol(bytes[i - 1])) {
            while i < len && !is_yaml_eol(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // Single-quoted scalar.
        if b == b'\'' && at_token_start {
            saw_doc_content = true;
            if flow_depth == 0 && current_is_seq_item {
                current_entry_indent = i.saturating_sub(line_byte_start);
            }
            charge_event(&mut event_count)?;
            if let Some(top) = anchor_stack.last_mut() {
                if top.on_def_line && !top.entered_nested_flow {
                    top.saw_inline_content = true;
                }
                top.has_content = true;
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line_byte_start = i + 1;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            at_token_start = false;
            just_closed_json_token = true;
            continue;
        }

        // Double-quoted scalar.
        if b == b'"' && at_token_start {
            saw_doc_content = true;
            if flow_depth == 0 && current_is_seq_item {
                current_entry_indent = i.saturating_sub(line_byte_start);
            }
            charge_event(&mut event_count)?;
            if let Some(top) = anchor_stack.last_mut() {
                if top.on_def_line && !top.entered_nested_flow {
                    top.saw_inline_content = true;
                }
                top.has_content = true;
            }
            i += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line_byte_start = i + 1;
                }
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            at_token_start = false;
            just_closed_json_token = true;
            continue;
        }

        // Block scalar (`|` or `>`).
        if (b == b'|' || b == b'>') && at_token_start && flow_depth == 0 {
            if let Some((explicit_indent, next_line_pos)) = parse_block_scalar_header(bytes, i) {
                saw_doc_content = true;
                charge_event(&mut event_count)?;
                if let Some(top) = anchor_stack.last_mut() {
                    top.has_content = true;
                }
                i = next_line_pos;
                let mut content_indent: Option<usize> =
                    explicit_indent.map(|d| line_indent.saturating_add(d));
                while i < len {
                    let ls = i;
                    while i < len && bytes[i] == b' ' {
                        i += 1;
                    }
                    let ind = i - ls;
                    if i >= len {
                        break;
                    }
                    if is_yaml_eol(bytes[i]) {
                        if bytes[i] == b'\r' {
                            i += 1;
                            if i < len && bytes[i] == b'\n' {
                                i += 1;
                            }
                        } else {
                            i += 1;
                        }
                        continue;
                    }
                    let min_indent = match content_indent {
                        Some(ci) => ci,
                        None => {
                            if ind > line_indent {
                                content_indent = Some(ind);
                                ind
                            } else {
                                i = ls;
                                break;
                            }
                        }
                    };
                    if ind < min_indent {
                        i = ls;
                        break;
                    }
                    while i < len && !is_yaml_eol(bytes[i]) {
                        i += 1;
                    }
                    if i < len && bytes[i] == b'\r' {
                        i += 1;
                        if i < len && bytes[i] == b'\n' {
                            i += 1;
                        }
                    } else if i < len && bytes[i] == b'\n' {
                        i += 1;
                    }
                }
                for scope in &mut anchor_stack {
                    scope.on_def_line = false;
                }
                line_start = true;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
        }

        match b {
            b'[' | b'{' if flow_depth > 0 || at_token_start => {
                saw_doc_content = true;
                charge_event(&mut event_count)?;
                if let Some(top) = anchor_stack.last_mut() {
                    if !top.has_content {
                        top.entered_nested_flow = true;
                    }
                    top.has_content = true;
                }
                flow_depth += 1;
                if flow_depth > budget.max_depth {
                    return Err("Clash 入口配置嵌套层数超过上限".into());
                }
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b']' | b'}' if flow_depth > 0 => {
                saw_doc_content = true;
                charge_event(&mut event_count)?;
                flow_depth = flow_depth.saturating_sub(1);
                while let Some(top) = anchor_stack.last() {
                    if (top.started_in_flow || top.entered_nested_flow)
                        && flow_depth <= top.flow_depth
                    {
                        let scope = anchor_stack.pop().unwrap();
                        close_anchor_scope(
                            scope,
                            i + 1,
                            event_count,
                            &mut anchor_own_bytes,
                            &mut anchor_own_events,
                        );
                    } else {
                        break;
                    }
                }
                i += 1;
                at_token_start = false;
                just_closed_json_token = true;
                continue;
            }
            b',' if flow_depth > 0 => {
                while let Some(top) = anchor_stack.last() {
                    if top.started_in_flow && flow_depth == top.flow_depth {
                        let scope = anchor_stack.pop().unwrap();
                        close_anchor_scope(
                            scope,
                            i,
                            event_count,
                            &mut anchor_own_bytes,
                            &mut anchor_own_events,
                        );
                    } else {
                        break;
                    }
                }
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b':' if (just_closed_json_token
                || i + 1 >= len
                || is_yaml_ws(bytes[i + 1])
                || is_yaml_eol(bytes[i + 1])
                || (flow_depth > 0 && matches!(bytes[i + 1], b',' | b']' | b'}'))) =>
            {
                saw_doc_content = true;
                if flow_depth == 0 {
                    // Close key-attached inline anchor (`&k key: val`) before mapping value.
                    while let Some(top) = anchor_stack.last() {
                        if !top.started_in_flow
                            && !top.entered_nested_flow
                            && top.on_def_line
                            && top.has_content
                        {
                            let scope = anchor_stack.pop().unwrap();
                            close_anchor_scope(
                                scope,
                                i,
                                event_count,
                                &mut anchor_own_bytes,
                                &mut anchor_own_events,
                            );
                        } else {
                            break;
                        }
                    }
                    current_is_seq_item = false;
                } else {
                    while let Some(top) = anchor_stack.last() {
                        if top.started_in_flow && flow_depth == top.flow_depth && top.has_content {
                            let scope = anchor_stack.pop().unwrap();
                            close_anchor_scope(
                                scope,
                                i,
                                event_count,
                                &mut anchor_own_bytes,
                                &mut anchor_own_events,
                            );
                        } else {
                            break;
                        }
                    }
                }
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b'-' if at_token_start
                && flow_depth == 0
                && (i + 1 >= len || is_yaml_ws(bytes[i + 1]) || is_yaml_eol(bytes[i + 1])) =>
            {
                saw_doc_content = true;
                current_entry_indent = i.saturating_sub(line_byte_start);
                current_is_seq_item = true;
                if let Some(top) = anchor_stack.last_mut() {
                    top.has_content = true;
                }
                charge_event(&mut event_count)?;
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            b'?' if at_token_start
                && (i + 1 >= len || is_yaml_ws(bytes[i + 1]) || is_yaml_eol(bytes[i + 1])) =>
            {
                saw_doc_content = true;
                if let Some(top) = anchor_stack.last_mut() {
                    top.has_content = true;
                }
                charge_event(&mut event_count)?;
                i += 1;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
            _ => {}
        }

        // Explicit / custom YAML tags (`!tag`, `!!binary`, `!!ruby/object`, `!<...>`).
        if b == b'!' && at_token_start {
            return Err("Clash 入口配置禁止自定义 YAML 标签".into());
        }

        // YAML anchor definition (`&name`).
        if b == b'&' && at_token_start {
            saw_doc_content = true;
            charge_event(&mut event_count)?;
            let start = i + 1;
            let mut end = start;
            while end < len && is_anchor_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                let name = std::str::from_utf8(&bytes[start..end])
                    .unwrap_or("")
                    .to_string();
                let anchor_id = anchor_edges.len();
                if anchor_id + 1 > budget.max_anchors {
                    return Err("Clash 入口配置锚点数量超过上限".into());
                }
                anchor_edges.push(Vec::new());
                anchor_own_bytes.push(1);
                anchor_own_events.push(1);
                anchor_names.insert(name, anchor_id);
                anchor_stack.push(AnchorScope {
                    id: anchor_id,
                    flow_depth,
                    scope_indent: current_entry_indent,
                    is_seq_item: current_is_seq_item,
                    started_in_flow: flow_depth > 0,
                    on_def_line: true,
                    has_content: false,
                    saw_inline_content: false,
                    entered_nested_flow: false,
                    start_pos: end,
                    start_events: event_count,
                });
                i = end;
                at_token_start = true;
                just_closed_json_token = false;
                continue;
            }
        }

        // YAML alias reference (`*name`).
        if b == b'*' && at_token_start {
            saw_doc_content = true;
            if flow_depth == 0 && current_is_seq_item {
                current_entry_indent = i.saturating_sub(line_byte_start);
            }
            charge_event(&mut event_count)?;
            let start = i + 1;
            let mut end = start;
            while end < len && is_anchor_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                total_raw_aliases += 1;
                if budget.max_aliases_expanded == 0 || total_raw_aliases > budget.max_aliases_expanded
                {
                    return Err("Clash 入口配置触发 YAML 别名展开限制".into());
                }
                let name = std::str::from_utf8(&bytes[start..end]).unwrap_or("");
                let Some(&target_id) = anchor_names.get(name) else {
                    return Err("Clash 入口配置包含未定义 YAML 别名".into());
                };
                if let Some(enclosing) = anchor_stack.last_mut() {
                    enclosing.has_content = true;
                    anchor_edges[enclosing.id].push(target_id);
                } else {
                    root_aliases.push(target_id);
                }
                i = end;
                at_token_start = false;
                just_closed_json_token = false;
                continue;
            }
        }

        // Unquoted merge key `<<:`.
        if b == b'<' && at_token_start && i + 1 < len && bytes[i + 1] == b'<' {
            let mut look = i + 2;
            while look < len && is_yaml_ws(bytes[look]) {
                look += 1;
            }
            if look < len
                && bytes[look] == b':'
                && (look + 1 >= len
                    || is_yaml_ws(bytes[look + 1])
                    || is_yaml_eol(bytes[look + 1])
                    || flow_depth > 0)
            {
                return Err("Clash 入口配置禁止 YAML 合并键".into());
            }
        }

        saw_doc_content = true;
        if at_token_start {
            if flow_depth == 0 && current_is_seq_item {
                current_entry_indent = i.saturating_sub(line_byte_start);
            }
            charge_event(&mut event_count)?;
            if let Some(top) = anchor_stack.last_mut() {
                top.has_content = true;
            }
        }
        i += 1;
        at_token_start = false;
        just_closed_json_token = false;
    }

    while let Some(scope) = anchor_stack.pop() {
        close_anchor_scope(
            scope,
            len,
            event_count,
            &mut anchor_own_bytes,
            &mut anchor_own_events,
        );
    }

    if total_raw_aliases > 0 {
        check_alias_expansion_graph(
            &anchor_edges,
            &anchor_own_bytes,
            &anchor_own_events,
            &root_aliases,
            len,
            event_count,
            budget,
        )?;
    }

    Ok(())
}

fn check_alias_expansion_graph(
    anchor_edges: &[Vec<usize>],
    anchor_own_bytes: &[usize],
    anchor_own_events: &[usize],
    root_aliases: &[usize],
    raw_len: usize,
    base_events: usize,
    budget: &ParseBudget,
) -> Result<()> {
    let mut states: Vec<Option<AnchorVisit>> = vec![None; anchor_edges.len()];

    fn dfs(
        id: usize,
        edges: &[Vec<usize>],
        own_bytes: &[usize],
        own_events: &[usize],
        states: &mut [Option<AnchorVisit>],
        budget: &ParseBudget,
    ) -> Result<(usize, usize, usize, usize)> {
        if let Some(state) = states[id] {
            return match state {
                AnchorVisit::Visiting => Err("Clash 入口配置检测到循环 YAML 别名".into()),
                AnchorVisit::Visited {
                    depth,
                    calls,
                    expanded_bytes,
                    expanded_events,
                } => Ok((depth, calls, expanded_bytes, expanded_events)),
            };
        }
        states[id] = Some(AnchorVisit::Visiting);
        let mut max_child_depth = 0usize;
        let mut child_calls = 0usize;
        let mut child_bytes = 0usize;
        let mut child_events = 0usize;
        for &child in &edges[id] {
            let (cd, cc, cb, ce) = dfs(child, edges, own_bytes, own_events, states, budget)?;
            max_child_depth = max_child_depth.max(cd);
            child_calls = child_calls.saturating_add(cc);
            child_bytes = child_bytes.saturating_add(cb);
            child_events = child_events.saturating_add(ce);
            if child_calls > budget.max_aliases_expanded
                || child_bytes > budget.max_expanded_bytes
                || child_events > budget.max_total_nodes
            {
                return Err("Clash 入口配置触发 YAML 别名炸弹保护".into());
            }
        }
        let depth = 1 + max_child_depth;
        if depth > budget.max_alias_depth {
            return Err("Clash 入口配置 YAML 别名层级超过上限".into());
        }
        let calls = 1usize.saturating_add(child_calls);
        let expanded_bytes = own_bytes[id].saturating_add(child_bytes);
        let expanded_events = own_events[id].saturating_add(child_events);
        if calls > budget.max_aliases_expanded
            || expanded_bytes > budget.max_expanded_bytes
            || expanded_events > budget.max_total_nodes
        {
            return Err("Clash 入口配置触发 YAML 别名炸弹保护".into());
        }
        states[id] = Some(AnchorVisit::Visited {
            depth,
            calls,
            expanded_bytes,
            expanded_events,
        });
        Ok((depth, calls, expanded_bytes, expanded_events))
    }

    let mut total_expanded_calls = 0usize;
    let mut total_expanded_bytes = raw_len;
    let mut total_expanded_events = base_events;
    for anchor_id in 0..anchor_edges.len() {
        let (_depth, calls, expanded_bytes, expanded_events) = dfs(
            anchor_id,
            anchor_edges,
            anchor_own_bytes,
            anchor_own_events,
            &mut states,
            budget,
        )?;
        let direct_calls = calls.saturating_sub(1);
        let direct_bytes = expanded_bytes.saturating_sub(anchor_own_bytes[anchor_id]);
        let direct_events = expanded_events.saturating_sub(anchor_own_events[anchor_id]);
        total_expanded_calls = total_expanded_calls.saturating_add(direct_calls);
        total_expanded_bytes = total_expanded_bytes.saturating_add(direct_bytes);
        total_expanded_events = total_expanded_events.saturating_add(direct_events);
        if total_expanded_calls > budget.max_aliases_expanded
            || total_expanded_bytes > budget.max_expanded_bytes
            || total_expanded_events > budget.max_total_nodes
        {
            return Err("Clash 入口配置触发 YAML 别名炸弹保护".into());
        }
    }
    for &target in root_aliases {
        let (_depth, calls, expanded_bytes, expanded_events) = dfs(
            target,
            anchor_edges,
            anchor_own_bytes,
            anchor_own_events,
            &mut states,
            budget,
        )?;
        total_expanded_calls = total_expanded_calls.saturating_add(calls);
        total_expanded_bytes = total_expanded_bytes.saturating_add(expanded_bytes);
        total_expanded_events = total_expanded_events.saturating_add(expanded_events);
        if total_expanded_calls > budget.max_aliases_expanded
            || total_expanded_bytes > budget.max_expanded_bytes
            || total_expanded_events > budget.max_total_nodes
        {
            return Err("Clash 入口配置触发 YAML 别名炸弹保护".into());
        }
    }
    Ok(())
}

/// Pluggable YAML-to-canonical-JSON backend trait isolating `serde_yaml 0.9.34`
/// behind a single streaming interface for M2b's `saphyr-parser` swap.
pub(crate) trait YamlBackend: Send + Sync {
    fn parse_yaml_to_canonical(&self, data: &[u8], budget: &ParseBudget) -> Result<Value>;
}

/// Default M1/M2 YAML backend wrapping `serde_yaml 0.9.34` with linear-time
/// raw lexical pre-scanning and streaming [`BudgetedCanonicalSeed`].
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SerdeYamlBackend;

impl YamlBackend for SerdeYamlBackend {
    fn parse_yaml_to_canonical(&self, data: &[u8], budget: &ParseBudget) -> Result<Value> {
        parse_yaml_with_serde_yaml(data, budget)
    }
}

pub(crate) const fn default_yaml_backend() -> SerdeYamlBackend {
    SerdeYamlBackend
}

struct BudgetTracker<'a> {
    budget: &'a ParseBudget,
    nodes: usize,
    expanded_bytes: usize,
    first_error: Option<String>,
}

impl<'a> BudgetTracker<'a> {
    const fn new(budget: &'a ParseBudget) -> Self {
        Self {
            budget,
            nodes: 0,
            expanded_bytes: 0,
            first_error: None,
        }
    }

    fn record_error<E: de::Error>(&mut self, msg: impl Into<String>) -> E {
        let s = msg.into();
        if self.first_error.is_none() {
            self.first_error = Some(s.clone());
        }
        E::custom(s)
    }

    fn take_error(&mut self) -> Option<String> {
        self.first_error.take()
    }

    fn charge_node<E: de::Error>(&mut self) -> std::result::Result<(), E> {
        self.nodes += 1;
        if self.nodes > self.budget.max_total_nodes {
            return Err(self.record_error("Clash 入口配置节点数量超出上限"));
        }
        Ok(())
    }

    fn charge_bytes<E: de::Error>(&mut self, len: usize) -> std::result::Result<(), E> {
        self.expanded_bytes = self.expanded_bytes.saturating_add(len);
        if self.expanded_bytes > self.budget.max_expanded_bytes {
            return Err(self.record_error("Clash 入口配置展开体量超出上限"));
        }
        Ok(())
    }
}

struct StrictStringKeySeed<'a, 'b> {
    tracker: &'a mut BudgetTracker<'b>,
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for StrictStringKeySeed<'a, 'b> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictStringKeyVisitor {
            tracker: self.tracker,
        })
    }
}

struct StrictStringKeyVisitor<'a, 'b> {
    tracker: &'a mut BudgetTracker<'b>,
}

impl<'de, 'a, 'b> Visitor<'de> for StrictStringKeyVisitor<'a, 'b> {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a UTF-8 string mapping key")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(3))?;
        if v == "<<" {
            return Err(self.tracker.record_error("Clash 入口配置禁止 YAML 合并键"));
        }
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error("Clash 入口配置包含非法空字节"));
        }
        Ok(v.to_owned())
    }

    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(3))?;
        if v == "<<" {
            return Err(self.tracker.record_error("Clash 入口配置禁止 YAML 合并键"));
        }
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error("Clash 入口配置包含非法空字节"));
        }
        Ok(v)
    }

    fn visit_bool<E: de::Error>(self, _v: bool) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_i64<E: de::Error>(self, _v: i64) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_u64<E: de::Error>(self, _v: u64) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, _seq: A) -> std::result::Result<Self::Value, A::Error> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_map<A: MapAccess<'de>>(self, _map: A) -> std::result::Result<Self::Value, A::Error> {
        Err(self.tracker.record_error("Clash 入口配置禁止非字符串键"))
    }

    fn visit_enum<A: EnumAccess<'de>>(
        self,
        _data: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        Err(self
            .tracker
            .record_error("Clash 入口配置禁止自定义 YAML 标签"))
    }
}

/// Streaming [`DeserializeSeed`] + [`Visitor`] converting a YAML document directly
/// into a recursively key-sorted canonical [`serde_json::Value`] while enforcing
/// depth, total node count, expanded bytes, strict string keys, duplicate-key
/// rejection, merge-key (`<<`) rejection, custom-tag rejection, and finite numbers
/// before materializing unbounded allocations.
pub(crate) struct BudgetedCanonicalSeed<'a, 'b> {
    tracker: &'a mut BudgetTracker<'b>,
    depth: usize,
}

impl<'a, 'b> BudgetedCanonicalSeed<'a, 'b> {
    fn new(tracker: &'a mut BudgetTracker<'b>) -> Self {
        Self { tracker, depth: 0 }
    }
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for BudgetedCanonicalSeed<'a, 'b> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a, 'b> Visitor<'de> for BudgetedCanonicalSeed<'a, 'b> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a budgeted canonical YAML value")
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(4)?;
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(4)?;
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(if v { 4 } else { 5 })?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(8)?;
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(8)?;
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_i128<E: de::Error>(self, _v: i128) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置包含非法浮点数"))
    }

    fn visit_u128<E: de::Error>(self, _v: u128) -> std::result::Result<Self::Value, E> {
        Err(self.tracker.record_error("Clash 入口配置包含非法浮点数"))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(16)?;
        if !v.is_finite() {
            return Err(self.tracker.record_error("Clash 入口配置包含非法浮点数"));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        let num = Number::from_f64(normalized)
            .ok_or_else(|| self.tracker.record_error::<E>("Clash 入口配置包含非法浮点数"))?;
        Ok(Value::Number(num))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(2))?;
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error("Clash 入口配置包含非法空字节"));
        }
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(v.len().saturating_add(2))?;
        if v.as_bytes().contains(&0) {
            return Err(self.tracker.record_error("Clash 入口配置包含非法空字节"));
        }
        Ok(Value::String(v))
    }

    fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> std::result::Result<Self::Value, E> {
        Err(self
            .tracker
            .record_error("Clash 入口配置禁止自定义 YAML 标签"))
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(2)?;
        let next_depth = self.depth + 1;
        if next_depth > self.tracker.budget.max_depth {
            return Err(self.tracker.record_error("Clash 入口配置嵌套层数超过上限"));
        }
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(BudgetedCanonicalSeed {
            tracker: self.tracker,
            depth: next_depth,
        })? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        self.tracker.charge_node()?;
        self.tracker.charge_bytes(2)?;
        let next_depth = self.depth + 1;
        if next_depth > self.tracker.budget.max_depth {
            return Err(self.tracker.record_error("Clash 入口配置嵌套层数超过上限"));
        }
        let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
        while let Some(key) = map.next_key_seed(StrictStringKeySeed {
            tracker: self.tracker,
        })? {
            if sorted.contains_key(&key) {
                return Err(self.tracker.record_error("Clash 入口配置包含重复键"));
            }
            let val = map.next_value_seed(BudgetedCanonicalSeed {
                tracker: self.tracker,
                depth: next_depth,
            })?;
            sorted.insert(key, val);
        }
        let mut out = Map::with_capacity(sorted.len());
        for (k, v) in sorted {
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }

    fn visit_enum<A: EnumAccess<'de>>(
        self,
        _data: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        Err(self
            .tracker
            .record_error("Clash 入口配置禁止自定义 YAML 标签"))
    }
}

fn parse_yaml_with_serde_yaml(data: &[u8], budget: &ParseBudget) -> Result<Value> {
    let clean = prescan_yaml(data, budget)?;
    let mut docs = serde_yaml::Deserializer::from_slice(clean);
    let Some(first_doc) = docs.next() else {
        return Err(INVALID_YAML.into());
    };
    let mut tracker = BudgetTracker::new(budget);
    let value = match BudgetedCanonicalSeed::new(&mut tracker).deserialize(first_doc) {
        Ok(v) => v,
        Err(err) => {
            if let Some(structured) = tracker.take_error() {
                return Err(structured);
            }
            let msg = err.to_string();
            if msg.contains("more than one document") {
                return Err("Clash 入口配置禁止多文档".into());
            }
            if msg.contains("recursion limit exceeded") {
                return Err("Clash 入口配置嵌套层数超过上限".into());
            }
            if msg.contains("repetition limit exceeded") {
                return Err("Clash 入口配置包含过多别名展开".into());
            }
            return Err(INVALID_YAML.into());
        }
    };
    if docs.next().is_some() {
        return Err("Clash 入口配置禁止多文档".into());
    }
    Ok(value)
}

pub(crate) fn parse_yaml_budgeted(data: &[u8], budget: &ParseBudget) -> Result<Value> {
    default_yaml_backend().parse_yaml_to_canonical(data, budget)
}

fn semantic_digest_v2(canonical: &Value) -> Result<[u8; 32]> {
    let bytes = serde_json::to_vec(canonical).map_err(|_| INVALID_YAML)?;
    let mut hasher = Sha256::new();
    hasher.update(b"cm-digest-v2:listeners-doc\n");
    hasher.update(&bytes);
    Ok(hasher.finalize().into())
}

#[derive(PartialEq)]
struct Stamp(u64, u64, u64, i64, i64, i64, i64);

fn stamp(m: Metadata) -> Result<Stamp> {
    if !m.is_file() {
        return Err(UNREADABLE.into());
    }
    if m.len() > LIMIT {
        return Err("Clash 配置过大".into());
    }
    Ok(Stamp(
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

// An open descriptor pins the inode. Vnode notifications catch in-place rewrites
// even when size and timestamp match. A failed watch disables reuse.
#[cfg(target_os = "macos")]
mod vnode {
    use std::{
        fs::File,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        ptr,
        sync::atomic::{AtomicBool, Ordering},
    };
    pub struct Watch {
        queue: OwnedFd,
        changed: AtomicBool,
    }
    impl Watch {
        pub fn new(file: &File) -> Option<Self> {
            let fd = unsafe { libc::kqueue() };
            if fd < 0 {
                return None;
            }
            // SAFETY: kqueue returned a new descriptor owned solely by this watch.
            let queue = unsafe { OwnedFd::from_raw_fd(fd) };
            let event = libc::kevent64_s {
                ident: file.as_raw_fd() as u64,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_ENABLE,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_DELETE
                    | libc::NOTE_LINK
                    | libc::NOTE_RENAME
                    | libc::NOTE_EXTEND
                    | libc::NOTE_ATTRIB
                    | libc::NOTE_REVOKE,
                data: 0,
                udata: 0,
                ext: [0; 2],
            };
            // SAFETY: one valid change, no output array or retained user pointers.
            if unsafe { libc::kevent64(fd, &event, 1, ptr::null_mut(), 0, 0, ptr::null()) } != 0 {
                return None;
            }
            Some(Self {
                queue,
                changed: AtomicBool::new(false),
            })
        }

        pub fn unchanged(&self) -> bool {
            const KEVENT_FLAG_IMMEDIATE: u32 = 0x1; // Darwin sys/event.h
            let mut event = std::mem::MaybeUninit::uninit();
            // SAFETY: zero changes, room for one event; its contents are not read.
            let n = unsafe {
                libc::kevent64(
                    self.queue.as_raw_fd(),
                    ptr::null(),
                    0,
                    event.as_mut_ptr(),
                    1,
                    KEVENT_FLAG_IMMEDIATE,
                    ptr::null(),
                )
            };
            if n != 0 {
                self.changed.store(true, Ordering::Release);
            }
            !self.changed.load(Ordering::Acquire)
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod vnode {
    pub struct Watch;
    impl Watch {
        pub fn new(_: &std::fs::File) -> Option<Self> {
            None
        }
        pub fn unchanged(&self) -> bool {
            false
        }
    }
}

pub struct Snapshot {
    watch: Option<vnode::Watch>,
    _file: File,
    stamp: Stamp,
    digest: [u8; 32],
    semantic_digest_v2: [u8; 32],
    managed: bool,
    pub entries: Value,
}

impl Snapshot {
    fn unchanged(&self, path: &Path) -> Result<bool> {
        Ok(
            self.stamp == stamp(fs::metadata(path).map_err(|_| UNREADABLE)?)?
                && !self.watch.as_ref().is_some_and(|w| !w.unchanged()),
        )
    }

    pub fn verify(&self, path: &Path) -> Result<()> {
        // An identical replacement during the live controller request is safe
        // only after re-reading the whole profile under a new file watch.
        if !self.unchanged(path)? {
            let next = load(path, self.managed)?;
            if next.digest != self.digest && next.semantic_digest_v2 != self.semantic_digest_v2 {
                return Err(CHANGED.into());
            }
        }
        Ok(())
    }
}

pub fn load(path: &Path, managed: bool) -> Result<Arc<Snapshot>> {
    let mut cache = CACHE.lock().map_err(|_| "无法确认入口配置状态")?;
    if let Some(previous) = cache.as_ref() {
        if previous.managed == managed && previous.watch.is_some() && previous.unchanged(path)? {
            return Ok(Arc::clone(previous));
        }
    }
    *cache = None;
    let mut snapshot = read_snapshot(path, managed)?;
    if !snapshot.unchanged(path)? {
        let next = read_snapshot(path, managed)?;
        if (next.digest != snapshot.digest
            && next.semantic_digest_v2 != snapshot.semantic_digest_v2)
            || !next.unchanged(path)?
        {
            return Err(CHANGED.into());
        }
        snapshot = next;
    }
    if snapshot.watch.is_some() {
        *cache = Some(snapshot.clone());
    }
    Ok(snapshot)
}

fn read_snapshot(path: &Path, managed: bool) -> Result<Arc<Snapshot>> {
    let file = File::open(path).map_err(|_| UNREADABLE)?;
    let watch = vnode::Watch::new(&file);
    let initial = stamp(file.metadata().map_err(|_| UNREADABLE)?)?;
    let mut data = Vec::with_capacity(initial.2 as usize);
    (&file)
        .take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| UNREADABLE)?;
    if data.len() as u64 != initial.2 {
        return Err(CHANGED.into());
    }
    let budget = if managed {
        ParseBudget::managed_json()
    } else {
        ParseBudget::external_verge()
    };
    let mut config = parse_yaml_budgeted(&data, &budget)?;
    let semantic_digest = semantic_digest_v2(&config)?;
    let entries = if managed {
        config
    } else {
        config
            .get_mut("listeners")
            .ok_or("缺少专用监听配置")?
            .take()
    };
    // Never keep unrelated configuration, endpoints, or credentials in the cache.
    let entries = Value::Array(
        entries
            .as_array()
            .ok_or("缺少专用监听配置")?
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "port": entry["port"], "listen": entry["listen"],
                    "type": entry["type"], "proxy": entry["proxy"]
                })
            })
            .collect(),
    );
    Ok(Arc::new(Snapshot {
        watch,
        _file: file,
        stamp: initial,
        digest: Sha256::digest(&data).into(),
        semantic_digest_v2: semantic_digest,
        managed,
        entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net;
    use serde_json::json;
    const GOOD: &str = "listeners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node, password: unused}\n";

    #[test]
    fn identical_rewrite_preserves_result_but_same_listener_new_endpoint_revokes_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let config = format!("{GOOD}proxies: [{{name: node, server: a.example}}]\n");
        fs::write(&path, &config).unwrap();
        let first = load(&path, false).unwrap();
        fs::write(&path, &config).unwrap();
        first.verify(&path).unwrap();
        let next = dir.path().join("replacement");
        fs::write(&next, &config).unwrap();
        fs::rename(next, &path).unwrap();
        first.verify(&path).unwrap();
        fs::write(&path, config.replace("a.example", "b.example")).unwrap();
        assert!(first.verify(&path).is_err());
        let changed = load(&path, false).unwrap();
        assert_eq!(changed.entries, first.entries);
        assert_ne!(changed.digest, first.digest);
    }

    #[test]
    fn changes_revoke_cached_entries_and_old_results() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.yaml");
        fs::write(&file, GOOD).unwrap();
        let first = load(&file, false).unwrap();
        assert!(!first.entries.to_string().contains("unused"));
        let good = json!({"node":{"type":"Vless"}});
        net::validate_entry(&first.entries, &good).unwrap();
        assert!(net::validate_entry(
            &load(&file, false).unwrap().entries,
            &json!({"node":{"type":"Direct"}})
        )
        .is_err());
        fs::write(&file, GOOD.replace("7893", "7894")).unwrap();
        assert!(first.verify(&file).is_err());
        let second = load(&file, false).unwrap();
        assert!(net::validate_entry(&second.entries, &good).is_err());
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, GOOD).unwrap();
        fs::rename(replacement, &file).unwrap();
        assert!(second.verify(&file).is_err());
        net::validate_entry(&load(&file, false).unwrap().entries, &good).unwrap();
        assert!(load(&file, true).is_err());
        fs::write(&file, "[").unwrap();
        assert!(load(&file, false).is_err());
        fs::write(&file, vec![b' '; LIMIT as usize + 1]).unwrap();
        assert!(load(&file, false).is_err());
        fs::remove_file(&file).unwrap();
        assert!(load(&file, false).is_err());
    }

    #[test]
    fn rejects_duplicate_keys_at_top_level_and_nested() {
        let budget = ParseBudget::external_verge();
        let top_dup = "listeners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node}\nlisteners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: DIRECT}\n";
        assert!(parse_yaml_budgeted(top_dup.as_bytes(), &budget).is_err());

        let nested_dup = "listeners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node, proxy: DIRECT}\n";
        assert!(parse_yaml_budgeted(nested_dup.as_bytes(), &budget).is_err());

        let block_nested_dup = "listeners:\n  - port: 7893\n    type: mixed\n    listen: 127.0.0.1\n    proxy: node\n    proxy: DIRECT\n";
        assert!(parse_yaml_budgeted(block_nested_dup.as_bytes(), &budget).is_err());

        let alias_dup = "k: &k \"proxy\"\nlisteners:\n  - {port: 7893, *k: node, proxy: DIRECT}\n";
        assert!(parse_yaml_budgeted(alias_dup.as_bytes(), &budget).is_err());

        let alias_merge = "m: &m \"<<\"\nbase: &b {proxy: DIRECT}\nlisteners:\n  - {*m: *b, port: 7893}\n";
        assert!(parse_yaml_budgeted(alias_merge.as_bytes(), &budget).is_err());

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("dup.yaml");
        fs::write(&file, nested_dup).unwrap();
        assert!(load(&file, false).is_err());
    }

    #[test]
    fn rejects_yaml_merge_keys_unquoted_flow_and_quoted() {
        let budget = ParseBudget::external_verge();
        for payload in [
            "base: &b\n  proxy: DIRECT\nlisteners:\n  - <<: *b\n    port: 7893\n    type: mixed\n    listen: 127.0.0.1\n",
            "base: &b {proxy: DIRECT}\nlisteners:\n  - {<<: *b, port: 7893, type: mixed, listen: 127.0.0.1}\n",
            "base: &b {proxy: DIRECT}\nlisteners:\n  - {<<:*b, port: 7893}\n",
            "listeners:\n  - {\"<<\": 1, port: 7893, type: mixed, listen: 127.0.0.1, proxy: node}\n",
            "listeners:\n  - {'<<': 1, port: 7893, type: mixed, listen: 127.0.0.1, proxy: node}\n",
        ] {
            assert!(
                parse_yaml_budgeted(payload.as_bytes(), &budget).is_err(),
                "merge key must be rejected: {payload}"
            );
        }
    }

    #[test]
    fn rejects_alias_bombs_cycles_depth_and_wide_expansion() {
        let budget = ParseBudget::external_verge();

        // Classic exponential Billion Laughs (2^10 = 1024+ expansions and chain depth > 4).
        let billion_laughs = concat!(
            "a: &a [\"lol\", \"lol\"]\n",
            "b: &b [*a, *a]\n",
            "c: &c [*b, *b]\n",
            "d: &d [*c, *c]\n",
            "e: &e [*d, *d]\n",
            "f: &f [*e, *e]\n",
            "g: &g [*f, *f]\n",
            "h: &h [*g, *g]\n",
            "i: &i [*h, *h]\n",
            "j: &j [*i, *i]\n",
            "k: [*j, *j]\n",
        );
        let started = std::time::Instant::now();
        assert!(parse_yaml_budgeted(billion_laughs.as_bytes(), &budget).is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(200));

        // Direct cycle.
        let cycle = "a: &a [*a]\n";
        assert!(parse_yaml_budgeted(cycle.as_bytes(), &budget).is_err());

        // Chain depth > MAX_ALIAS_DEPTH (4).
        let deep_chain = "a: &a [1]\nb: &b [*a]\nc: &c [*b]\nd: &d [*c]\ne: &e [*d]\nroot: *e\n";
        assert!(parse_yaml_budgeted(deep_chain.as_bytes(), &budget).is_err());

        // Shallow wide-string expansion bomb: 100 KB anchor aliased 200x => ~20 MiB > 16 MiB.
        let big = "x".repeat(100_000);
        let mut wide = format!("a: &a \"{big}\"\nb: [");
        for idx in 0..200 {
            if idx > 0 {
                wide.push_str(", ");
            }
            wide.push_str("*a");
        }
        wide.push_str("]\n");
        let started = std::time::Instant::now();
        assert!(parse_yaml_budgeted(wide.as_bytes(), &budget).is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(200));

        // Anchor count flood (> 512).
        let mut many_anchors = String::new();
        for idx in 0..520 {
            many_anchors.push_str(&format!("k{idx}: &a{idx} 1\n"));
        }
        assert!(parse_yaml_budgeted(many_anchors.as_bytes(), &budget).is_err());

        // Managed listeners.json forbids any YAML aliases/anchors.
        let managed_alias = "[&a {\"port\": 17893}, *a]\n";
        assert!(parse_yaml_budgeted(managed_alias.as_bytes(), &ParseBudget::managed_json()).is_err());

        // Small bounded non-merge alias in external Verge config still parses cleanly.
        let benign = "defaults: &def\n  host: example.com\nlisteners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node}\nextra: *def\n";
        assert!(parse_yaml_budgeted(benign.as_bytes(), &budget).is_ok());
    }

    #[test]
    fn rejects_excessive_depth_nodes_non_string_keys_tags_multidoc_and_bad_encoding() {
        let budget = ParseBudget::external_verge();

        // Flow nesting depth 32 ok, depth 33 rejected.
        let ok_flow = format!("{}{}", "[".repeat(32), "]".repeat(32));
        assert!(parse_yaml_budgeted(ok_flow.as_bytes(), &budget).is_ok());
        let deep_flow = format!("{}{}", "[".repeat(33), "]".repeat(33));
        assert!(parse_yaml_budgeted(deep_flow.as_bytes(), &budget).is_err());

        // Block nesting depth 32 ok, depth 33 rejected.
        let make_block = |levels: usize| {
            let mut s = String::new();
            for depth in 0..levels {
                s.push_str(&"  ".repeat(depth));
                s.push_str("a:\n");
            }
            s.push_str(&"  ".repeat(levels));
            s.push_str("1\n");
            s
        };
        assert!(parse_yaml_budgeted(make_block(32).as_bytes(), &budget).is_ok());
        assert!(parse_yaml_budgeted(make_block(33).as_bytes(), &budget).is_err());

        // Node count limit enforced (> 250,000 under default external budget, plus custom budget).
        let mut tiny_budget = budget;
        tiny_budget.max_total_nodes = 10;
        assert!(parse_yaml_budgeted(b"[1,2,3,4,5,6,7,8,9,10]\n", &tiny_budget).is_err());

        let mut huge_seq = String::from("[");
        for idx in 0..250_001 {
            if idx > 0 {
                huge_seq.push(',');
            }
            huge_seq.push('1');
        }
        huge_seq.push_str("]\n");
        assert!(huge_seq.len() <= LIMIT as usize);
        assert!(parse_yaml_budgeted(huge_seq.as_bytes(), &budget).is_err());

        // Non-string keys, custom tags, multi-doc, non-finite floats, BOM, embedded NUL.
        for bad in [
            b"true: 1\n".as_slice(),
            b"123: value\n",
            b"null: value\n",
            b"listeners: !custom []\n",
            b"data: !!binary R0lGODlh\n",
            b"%TAG !e! tag:example.com,2000:\nlisteners: []\n",
            b"---\nlisteners: []\n---\nlisteners: []\n",
            b"listeners: []\n...\nextra: 1\n",
            b"num: .nan\n",
            b"num: .inf\n",
            b"\xFF\xFEa: 1\n",
            b"listeners:\n  - proxy: a\0b\n",
        ] {
            assert!(parse_yaml_budgeted(bad, &budget).is_err());
        }
    }

    #[test]
    fn accepts_valid_plain_scalars_with_mid_string_yaml_indicators_and_unbalanced_brackets() {
        let budget = ParseBudget::external_verge();
        let mut yaml = String::from(concat!(
            "listeners:\n",
            "  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: HK &TW}\n",
            "proxies:\n",
            "  - name: Node *2\n",
            "    type: trojan\n",
            "    password: Fast !VIP\n",
            "  - name: HK &TW\n",
            "    type: vless\n",
            "    note: foo \"bar\" and 'baz'\n",
            "  - name: Pipe |bar and >baz\n",
            "    type: vless\n",
            "    merge_text: foo <<:bar\n",
            "    flow_merge_text: {k: foo <<:bar}\n",
            "    dangling_quote: foo \"\n",
            "    after_quote: ok\n",
        ));
        // 40 unquoted plain scalars containing unbalanced `[` / `{` in block mode must NOT overflow flow_depth.
        for idx in 0..40 {
            yaml.push_str(&format!("  - name: Node [{idx:02}\n    extra: tag {{{idx:02}\n"));
        }
        let parsed = parse_yaml_budgeted(yaml.as_bytes(), &budget)
            .expect("valid 0.6.2 Clash Verge YAML with plain-scalar indicators must parse");
        let proxies = parsed["proxies"].as_array().unwrap();
        assert_eq!(proxies[0]["name"], "Node *2");
        assert_eq!(proxies[0]["password"], "Fast !VIP");
        assert_eq!(proxies[1]["name"], "HK &TW");
        assert_eq!(proxies[1]["note"], "foo \"bar\" and 'baz'");
        assert_eq!(proxies[2]["name"], "Pipe |bar and >baz");
        assert_eq!(proxies[2]["merge_text"], "foo <<:bar");
        assert_eq!(proxies[2]["flow_merge_text"]["k"], "foo <<:bar");
        assert_eq!(proxies[2]["dangling_quote"], "foo \"");
        assert_eq!(proxies[2]["after_quote"], "ok");
        assert_eq!(proxies[3]["name"], "Node [00");
        assert_eq!(proxies[42]["extra"], "tag {39");

        // Mid-plain-scalar unbalanced quote must NOT hide a subsequent tag/merge/alias bomb.
        let hidden_tag = "dummy: foo \"\nlisteners: !custom []\n";
        assert!(prescan_yaml(hidden_tag.as_bytes(), &budget).is_err());
    }

    #[test]
    fn block_anchor_tracks_all_indented_children_and_nested_edges_against_expansion_bombs() {
        let budget = ParseBudget::external_verge();

        // Multi-line block mapping anchor whose first child is tiny (`b: 1`), second child is
        // 100 KiB (`big: "..."`): aliasing it 200x (~20 MiB > 16 MiB) MUST be caught by prescanner!
        let big = "x".repeat(100_000);
        let mut multiline_bomb = format!("a: &a\n  b: 1\n  big: \"{big}\"\nrefs: [");
        for idx in 0..200 {
            if idx > 0 {
                multiline_bomb.push_str(", ");
            }
            multiline_bomb.push_str("*a");
        }
        multiline_bomb.push_str("]\n");
        assert!(
            prescan_yaml(multiline_bomb.as_bytes(), &budget).is_err(),
            "prescanner must catch multi-line block anchor expansion bomb before serde_yaml"
        );

        // Multi-line block anchor with flow child on line 2 (`b: [1, 2]`) and large child on line 3.
        let mut flow_child_bomb = format!("a: &a\n  b: [1, 2]\n  big: \"{big}\"\nrefs: [");
        for idx in 0..200 {
            if idx > 0 {
                flow_child_bomb.push_str(", ");
            }
            flow_child_bomb.push_str("*a");
        }
        flow_child_bomb.push_str("]\n");
        assert!(
            prescan_yaml(flow_child_bomb.as_bytes(), &budget).is_err(),
            "prescanner must not pop block anchor when indented child closes a flow list"
        );

        // Multi-line block anchor whose nested alias edge lives on child line 3 (exponential bomb).
        let nested_edge_bomb = concat!(
            "a: &a\n  k: 1\n  v: [\"lol\", \"lol\"]\n",
            "b: &b\n  k: 1\n  v: [*a, *a]\n",
            "c: &c\n  k: 1\n  v: [*b, *b]\n",
            "d: &d\n  k: 1\n  v: [*c, *c]\n",
            "e: &e\n  k: 1\n  v: [*d, *d]\n",
            "root: *e\n",
        );
        assert!(
            prescan_yaml(nested_edge_bomb.as_bytes(), &budget).is_err(),
            "prescanner must track nested alias edges on subsequent indented lines of block anchors"
        );

        // Compact seq-item mapping anchor (`- a: &a\n    x: 1\n  b: *a`) closes cleanly at sibling key `b:`.
        let compact_ok = concat!(
            "listeners:\n",
            "  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node}\n",
            "items:\n",
            "  - a: &a\n",
            "      x: 1\n",
            "      y: 2\n",
            "    b: *a\n",
        );
        assert!(
            parse_yaml_budgeted(compact_ok.as_bytes(), &budget).is_ok(),
            "valid sibling alias in sequence-item mapping must succeed"
        );
    }

    #[test]
    fn semantic_digest_tolerates_formatting_only_rewrite_and_revokes_semantic_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("verge.yaml");
        let v1 = "listeners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node}\nproxies: [{name: node, server: a.example}]\n";
        let v1_reformatted = "# comment only\nproxies:\n  - server: a.example\n    name: node\nlisteners:\n  - proxy: node\n    listen: 127.0.0.1\n    type: mixed\n    port: 7893\n";
        let v2_changed = v1_reformatted.replace("a.example", "b.example");

        fs::write(&path, v1).unwrap();
        let first = load(&path, false).unwrap();
        fs::write(&path, v1_reformatted).unwrap();
        first.verify(&path).unwrap();
        fs::write(&path, v2_changed).unwrap();
        assert!(first.verify(&path).is_err());
    }

    #[test]
    fn prescan_rejects_interior_bom_and_unicode_line_breaks_and_streaming_seed_enforces_budgets() {
        let budget = ParseBudget::external_verge();

        // Interior U+FEFF (even after valid leading UTF-8 BOM or at column 0 of line 2) MUST fail.
        assert!(prescan_yaml("a: 1\n\u{FEFF}b: 2\n".as_bytes(), &budget).is_err());
        assert!(prescan_yaml("\u{FEFF}\u{FEFF}a: 1\n".as_bytes(), &budget).is_err());
        assert!(prescan_yaml("a: \"hello\u{FEFF}world\"\n".as_bytes(), &budget).is_err());

        // Unicode line breaks U+0085, U+2028, U+2029 MUST fail (preventing comment-bypass desync).
        for sep in ['\u{0085}', '\u{2028}', '\u{2029}'] {
            let payload = format!("a: &a [1, 2]\n# comment{sep}b: *a\n");
            assert!(
                prescan_yaml(payload.as_bytes(), &budget).is_err(),
                "Unicode line break U+{:04X} must be rejected",
                sep as u32
            );
        }

        // Streaming BudgetedCanonicalSeed enforces tight node/depth/expanded budgets via YamlBackend.
        let mut tiny_nodes = ParseBudget::external_verge();
        tiny_nodes.max_total_nodes = 5;
        assert!(default_yaml_backend()
            .parse_yaml_to_canonical(b"a: [1, 2, 3, 4, 5, 6]\n", &tiny_nodes)
            .is_err());

        let mut tiny_depth = ParseBudget::external_verge();
        tiny_depth.max_depth = 2;
        assert!(default_yaml_backend()
            .parse_yaml_to_canonical(b"a:\n  b:\n    c: 1\n", &tiny_depth)
            .is_err());

        // Duplicate keys, non-string keys, merge keys, and custom tags rejected during streaming deserialize.
        assert!(default_yaml_backend()
            .parse_yaml_to_canonical(b"a: 1\na: 2\n", &budget)
            .is_err());
        assert!(default_yaml_backend()
            .parse_yaml_to_canonical(b"true: 1\n", &budget)
            .is_err());
        assert!(default_yaml_backend()
            .parse_yaml_to_canonical(b"k: !custom val\n", &budget)
            .is_err());
    }

    #[test]
    #[ignore = "release benchmark, run separately"]
    fn benchmark_unchanged_listeners() {
        use std::{hint::black_box, time::Instant};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.yaml");
        for (count, nodes) in [(150, 0), (4000, 0), (50000, 0), (150, 15000)] {
            let mut data = format!("{GOOD}rules:\n");
            for i in 0..count {
                data.push_str(&format!("  - DOMAIN,site{i}.example,node\n"));
            }
            if nodes > 0 {
                data.push_str("proxies:\n");
                for i in 0..nodes {
                    data.push_str(&format!("  - {{name: n{i}, type: http, server: host{i}.example, port: 443, tls: true, udp: false}}\n"));
                }
            }
            let size = data.len();
            fs::write(&file, data).unwrap();
            let proxies = json!({"node":{"type":"Vless"}});
            let uncached = || {
                let bytes = fs::read(&file).unwrap();
                assert!(bytes.len() <= LIMIT as usize);
                let config: Value = serde_yaml::from_slice(&bytes).unwrap();
                net::validate_entry(&config["listeners"], black_box(&proxies)).unwrap();
            };
            let cached = || {
                let snapshot = load(&file, false).unwrap();
                net::validate_entry(&snapshot.entries, black_box(&proxies)).unwrap();
                snapshot.verify(&file).unwrap();
            };
            fn median_us(f: impl Fn(), n: usize) -> f64 {
                let mut times = Vec::new();
                for _ in 0..7 {
                    let start = Instant::now();
                    for _ in 0..n {
                        f();
                    }
                    times.push(start.elapsed().as_nanos());
                }
                times.sort();
                times[3] as f64 / n as f64 / 1000.0
            }
            cached();
            let baseline = median_us(uncached, if size < 5000 { 50 } else { 2 });
            let optimized = median_us(cached, 1000);
            println!("bytes={size} rules={count} nodes={nodes} baseline_us={baseline:.3} optimized_us={optimized:.3} ratio={:.1}", baseline/optimized);
        }
    }
}
