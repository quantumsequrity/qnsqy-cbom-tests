//! qnsqy-cbom for a page in a browser. The files that a visitor chooses are
//! read on their own computer, a piece at a time, and leave it at no moment:
//! this code opens no connection, and the policy of the page allows none.

mod blocks;

use blocks::Blocks;
use js_sys::Uint8Array;
use qnsqy_cbom::fsio::ReadAt;
use qnsqy_cbom::limits::Watch;
use qnsqy_cbom::model::{Inventory, Severity};
use qnsqy_cbom::output::{render, Format, RenderOptions};
use qnsqy_cbom::scan::{scan_given, Given, ScanOptions};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use web_sys::{Blob, FileReaderSync};

/// How many entries a result may have. The program allows more of them: here
/// they have to fit into the 4 GB that a page can use at the most.
const MOST_ENTRIES: usize = 20_000;

/// A file of the visitor. The browser reads a piece of it when it is asked
/// for, so that an image of several gigabytes is never in memory as a whole.
#[derive(Debug)]
struct Chosen {
    file: Blob,
    reader: Rc<FileReaderSync>,
    size: u64,
    blocks: Blocks,
}

/// What the browser says when it cannot read, as an error of a file.
fn failed(why: &JsValue) -> io::Error {
    let why = js_sys::Reflect::get(why, &"name".into())
        .ok()
        .and_then(|name| name.as_string())
        .unwrap_or_else(|| "the browser gave no reason".to_string());
    io::Error::other(why)
}

impl Chosen {
    /// Ask the browser for a piece that lies in the file.
    #[allow(clippy::cast_precision_loss)] // files have fewer than 2^53 bytes
    fn ask(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let end = offset + out.len() as u64;
        let piece = self
            .file
            .slice_with_f64_and_f64(offset as f64, end as f64)
            .map_err(|why| failed(&why))?;
        let bytes = self
            .reader
            .read_as_array_buffer(&piece)
            .map_err(|why| failed(&why))?;
        let bytes = Uint8Array::new(&bytes);
        let to = out.get_mut(..bytes.length() as usize).unwrap_or_default();
        bytes.subarray(0, to.len() as u32).copy_to(to);
        Ok(to.len())
    }
}

impl ReadAt for Chosen {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        self.blocks
            .read_at(offset, out, |at, piece| self.ask(at, piece))
    }
}

// What worker.js does with the news of a scan that runs.
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = self, js_name = filesRead)]
    fn files_read(count: f64);
    #[wasm_bindgen(js_namespace = self, js_name = fileHolds)]
    fn file_holds(number: f64, path: &str);
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(text: &str);
}

/// A file in which something was found.
#[derive(Debug, Serialize)]
struct Square<'a> {
    /// Its place in the order in which the files were read
    number: u64,
    path: &'a str,
    /// Whether something in it has to change
    change: bool,
    /// The names of what was found
    names: Vec<&'a str>,
}

/// What a scan found.
#[wasm_bindgen]
#[derive(Debug)]
pub struct Found {
    inventory: Inventory,
    options: RenderOptions,
    holding: Vec<(u64, String)>,
}

#[wasm_bindgen]
impl Found {
    /// The result in a format of the program, by its name: `html`,
    /// `cyclonedx`, `text` and so on.
    ///
    /// # Errors
    ///
    /// When there is no such format, or the document cannot be made.
    pub fn write(&self, format: &str) -> Result<Vec<u8>, JsError> {
        let format = Format::parse(format)?;
        Ok(render(&self.inventory, format, &self.options)?)
    }

    /// How many findings there are.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn findings(&self) -> usize {
        self.inventory.findings.len()
    }

    /// How many different entries there are.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn entries(&self) -> usize {
        self.inventory.len()
    }

    /// Whether everything was read.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn whole(&self) -> bool {
        !self.inventory.scan.is_incomplete()
    }

    /// The files in which something was found, as JSON.
    ///
    /// # Errors
    ///
    /// When it cannot be written, which is a defect of this code.
    pub fn squares(&self) -> Result<String, JsError> {
        let mut weak: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for finding in &self.inventory.findings {
            if finding.severity >= Severity::Medium {
                weak.entry(finding.asset.as_str())
                    .or_default()
                    .push(finding);
            }
        }
        let mut at: BTreeMap<&str, (BTreeSet<&str>, bool)> = BTreeMap::new();
        for asset in self.inventory.assets() {
            let weak = weak.get(asset.bom_ref.as_str());
            for place in &asset.occurrences {
                let (names, change) = at.entry(place.location.as_str()).or_default();
                names.insert(asset.name.as_str());
                *change |= weak.is_some_and(|all| all.iter().any(|one| one.is_about(place)));
            }
        }
        let squares = self.holding.iter().map(|(number, path)| {
            let (names, change) = at.remove(path.as_str()).unwrap_or_default();
            Square {
                number: *number,
                path,
                change,
                names: names.into_iter().collect(),
            }
        });
        Ok(serde_json::to_string(&squares.collect::<Vec<_>>())?)
    }

    /// How many files were read.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn files(&self) -> f64 {
        self.inventory.scan.files_examined as f64
    }
}

/// Scan the files that a visitor chose. `names` are their paths, `files` their
/// contents in the same order, and `now` is the time in seconds since 1970.
///
/// # Errors
///
/// When the browser gives no way to read a file.
#[wasm_bindgen]
pub fn scan(label: &str, names: Vec<String>, files: Vec<Blob>, now: f64) -> Result<Found, JsValue> {
    let reader = Rc::new(FileReaderSync::new()?);
    let given = names.into_iter().zip(files).map(|(name, file)| {
        let size = file.size() as u64;
        let content = Chosen {
            size,
            blocks: Blocks::of(size),
            reader: Rc::clone(&reader),
            file,
        };
        Given {
            name,
            content: Rc::new(content),
        }
    });
    let mut options = ScanOptions::at(now as i64);
    options.limits.max_entries = MOST_ENTRIES;
    options.limits.watch = Watch::new(|files| {
        if let Some(files) = files {
            files_read(files as f64);
        }
        None
    });
    let mut holding = Vec::new();
    let inventory = scan_given(label, given.collect(), &options, &mut |number, path| {
        file_holds(number as f64, path);
        holding.push((number, path.to_string()));
    });
    let options = RenderOptions {
        timestamp: inventory.scan.started.clone(),
        serial: None,
        reproducible: false,
        tool_sha256: None,
        findings_as_vulnerabilities: false,
    };
    Ok(Found {
        inventory,
        options,
        holding,
    })
}

/// A defect in this code ends the scan: the reason goes to the console.
#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|defect| console_error(&defect.to_string())));
}

/// The version of the program that this is.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    qnsqy_cbom::TOOL_VERSION.to_string()
}
