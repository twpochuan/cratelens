use crate::facts::{Collector, Reference};
use crate::workspace_paths::{WorkspacePaths, canonical};
use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def_id::LOCAL_CRATE;
use rustc_interface::interface::Compiler;
use rustc_middle::ty::TyCtxt;
use rustc_span::{SourceFileHash, SourceFileHashAlgorithm};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Serialize)]
struct Unit {
    reads: BTreeMap<PathBuf, String>,
    package_dir: PathBuf,
    src: PathBuf,
    crate_name: String,
    test: bool,
    cfg_digest: String,
    extra_filename: String,
    target_triple: Option<String>,
    compiler_id: &'static str,
    host: &'static str,
    refs: Vec<Reference>,
    dependencies: BTreeMap<String, Vec<PathBuf>>,
    ambiguous_templates: BTreeSet<u64>,
    unattributed_references: usize,
    api_gap: Option<String>,
    default_inputs: BTreeMap<String, Vec<(u64, bool)>>,
    inactive_items: BTreeSet<(String, usize, usize, &'static str)>,
    unmatched_macro: Option<(String, usize, usize)>,
}

fn effective_cfg(tcx: TyCtxt<'_>) -> String {
    let mut entries: Vec<_> = tcx
        .sess
        .config
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_ref().map(|v| v.as_str())))
        .collect();
    entries.sort_unstable();
    // Distinguish a bare predicate from an empty value, and keep user cfg values out of reports.
    let bytes = serde_json::to_vec(&entries).expect("compiler cfg strings serialize");
    let hash = SourceFileHash::new_in_memory(SourceFileHashAlgorithm::Sha256, bytes).to_string();
    hash.strip_prefix("sha256=")
        .expect("SHA-256 compiler hash")
        .to_owned()
}

struct Capture {
    sites: crate::macro_sites::Expansions,
    reads: crate::inputs::Inputs,
    paths: WorkspacePaths,
    members: BTreeSet<PathBuf>,
    package_dir: PathBuf,
    explicit_target: bool,
    unit: Option<Unit>,
}

impl Callbacks for Capture {
    fn config(&mut self, config: &mut rustc_interface::interface::Config) {
        self.reads.install(config);
    }
    fn after_expansion<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        #[cfg(not(rustc_100))]
        {
            let resolved = tcx.resolver_for_lowering().borrow();
            self.sites.expanded(&resolved.1, |id| {
                resolved.0.owners.get(&id).map(|o| o.def_id)
            });
        }
        #[cfg(rustc_100)]
        {
            let (resolver, krate) = tcx.resolver_for_lowering();
            let resolved = resolver.borrow();
            self.sites.expanded(&krate.borrow(), |id| {
                resolved.owners.get(&id).map(|o| o.def_id)
            });
        }
        Compilation::Continue
    }
    fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        let Some(src) = tcx.sess.io.input.opt_path().and_then(|p| canonical(p).ok()) else {
            return Compilation::Continue;
        };
        // rustc retains some inactive identifiers for diagnostics. Never
        // publish arbitrary cfg values or treat this as an exhaustive list.
        let inactive_items = tcx
            .stripped_cfg_items(LOCAL_CRATE)
            .iter()
            .filter_map(|item| {
                let (cfg, span) = &item.cfg;
                if span.is_dummy() || span.from_expansion() {
                    return None;
                }
                let (file, line, column) = self.paths.location(tcx.sess.source_map(), *span)?;
                let condition = match cfg {
                    rustc_ast::attr::data_structures::CfgEntry::NameValue {
                        name, value, ..
                    } => match (name.as_str(), value) {
                        ("windows", None) => "windows",
                        ("unix", None) => "unix",
                        ("test", None) => "test",
                        ("feature", Some(_)) => "feature",
                        ("debug_assertions", None) => "debug_assertions",
                        _ => "other",
                    },
                    _ => "other",
                };
                Some((file, line, column, condition))
            })
            .collect();
        let pointers = self.sites.pointer_sites(tcx, &mut self.paths);
        let mut collector = Collector::new(tcx, &mut self.paths);
        collector.pointers = pointers;
        if let Some(parameters) = self.sites.parameters(tcx) {
            collector.parameters = parameters;
        } else {
            collector.api_gap =
                Some("could not match expanded parameters to the lowered signature".into());
        }
        collector.root_module();
        tcx.hir_walk_toplevel_module(&mut collector);
        let missing_macros = collector.finish(&mut self.sites, |def| {
            if def.is_local() {
                return true;
            }
            let root = tcx.def_span(def.krate.as_def_id());
            if root.is_dummy() {
                return false;
            }
            let map = tcx.sess.source_map();
            let file = map.lookup_source_file(root.lo());
            let rustc_span::FileName::Real(name) = &file.name else {
                return false;
            };
            if let Some(path) = name.local_path() {
                return canonical(path).is_ok_and(|p| self.members.contains(&p));
            }
            // Imported metadata may retain only the remapped crate root.
            let scope = rustc_span::RemapPathScopeComponents::DIAGNOSTICS;
            self.members.iter().any(|path| {
                let mapped = map.path_mapping().to_real_filename(map.working_dir(), path);
                mapped.embeddable_name(scope).1 == name.embeddable_name(scope).1
            })
        });
        self.unit = Some(Unit {
            inactive_items,
            reads: Default::default(),
            package_dir: self.package_dir.clone(),
            src,
            crate_name: tcx.crate_name(LOCAL_CRATE).to_string(),
            test: tcx.sess.opts.test,
            cfg_digest: effective_cfg(tcx),
            extra_filename: tcx.sess.opts.cg.extra_filename.clone(),
            target_triple: self
                .explicit_target
                .then(|| tcx.sess.opts.target_triple.tuple().to_owned()),
            compiler_id: env!("CRATELENS_RUSTC_COMMIT"),
            host: env!("CRATELENS_RUSTC_HOST"),
            refs: collector.references,
            // Only the CLI can map these compiler-local identities to
            // Cargo packages. Keep artifact paths inside the private run.
            dependencies: tcx
                .crates(())
                .iter()
                .filter_map(|&krate| {
                    let paths = tcx.used_crate_source(krate);
                    if paths
                        .paths()
                        .any(|path| path.starts_with(tcx.sess.opts.sysroot.path()))
                    {
                        return None;
                    }
                    Some((
                        format!("{:?}", tcx.stable_crate_id(krate)),
                        paths.paths().cloned().collect(),
                    ))
                })
                .collect(),
            ambiguous_templates: std::mem::take(&mut self.sites.ambiguous),
            unattributed_references: collector.unattributed + missing_macros.len(),
            api_gap: collector.api_gap,
            default_inputs: collector.default_inputs,
            unmatched_macro: missing_macros
                .into_iter()
                .filter_map(|span| self.paths.location(tcx.sess.source_map(), span))
                .min(),
        });
        Compilation::Continue
    }
}

fn publish(dir: &Path, unit: Unit) -> io::Result<()> {
    for index in 0.. {
        let stem = format!("unit-{}-{index}", std::process::id());
        let ready = dir.join(format!("{stem}.json"));
        if ready.exists() {
            continue;
        }
        let pending = dir.join(format!("{stem}.pending"));
        let file = match File::create_new(&pending) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, &unit)?;
        writer.flush()?;
        drop(writer);
        return fs::rename(pending, ready);
    }
    unreachable!()
}

fn directory(variable: &'static str) -> io::Result<PathBuf> {
    let path =
        env::var_os(variable).ok_or_else(|| io::Error::other(format!("missing {variable}")))?;
    canonical(Path::new(&path))
}

pub(crate) fn compile(rustc: &str, arguments: &[String]) -> ExitCode {
    let query = arguments.iter().any(|arg| {
        matches!(arg.as_str(), "-V" | "-vV" | "--version" | "--print")
            || arg.starts_with("--print=")
    });
    if query {
        return match Command::new(rustc).args(arguments).status() {
            Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
            Err(error) => {
                eprintln!("could not run compiler query: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let inputs = (|| -> io::Result<_> {
        let members = env::var_os("CRATELENS_MEMBER_SOURCES")
            .ok_or_else(|| io::Error::other("missing workspace member sources"))?;
        Ok((
            WorkspacePaths::new(&directory("CRATELENS_WORKSPACE_ROOT")?)?,
            directory("CARGO_MANIFEST_DIR")?,
            directory("CRATELENS_FACTS_DIR")?,
            serde_json::from_slice(&fs::read(members)?)?,
        ))
    })();
    let (paths, package_dir, facts_dir, members) = match inputs {
        Ok(inputs) => inputs,
        Err(error) => {
            eprintln!("could not open workspace fact inputs: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut capture = Capture {
        sites: Default::default(),
        members,
        reads: Default::default(),
        paths,
        package_dir,
        explicit_target: arguments
            .iter()
            .any(|arg| arg == "--target" || arg.starts_with("--target=")),
        unit: None,
    };
    // The compiler consumes argv[0] and preserves Cargo's diagnostics, metadata and linker outputs.
    let args: Vec<_> = std::iter::once(rustc.to_owned())
        .chain(arguments.iter().cloned())
        .collect();
    let status =
        rustc_driver::catch_with_exit_code(|| rustc_driver::run_compiler(&args, &mut capture));
    if status == ExitCode::SUCCESS
        && let Some(mut unit) = capture.unit
        && let Err(error) = {
            unit.reads = capture.reads.take();
            publish(&facts_dir, unit)
        }
    {
        // Cargo still reports its successful artifact. The launcher detects the missing fact.
        eprintln!("could not publish workspace fact: {error}");
    }
    status
}
