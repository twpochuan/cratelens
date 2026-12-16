#![feature(rustc_private)]

extern crate rustc_ast;
extern crate rustc_attr_ir;
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_hir_analysis;
extern crate rustc_interface;
extern crate rustc_metadata;
extern crate rustc_middle;
extern crate rustc_privacy;
extern crate rustc_span;
extern crate rustc_trait_selection;

mod compiler;
#[path = "../../conditional.rs"]
mod conditional;
mod facts;
mod identity;
mod inputs;
mod macro_sites;
mod receivers;
mod symbols;
mod usage;
mod workspace;
mod workspace_paths;

use crate::symbols::definition_path;
use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def::DefKind;
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{Expr, ExprKind};
use rustc_interface::interface::Compiler;
use rustc_middle::ty::{self, TyCtxt, TypeckResults};
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

#[derive(Default)]
struct Probe {
    // Keep repeated calls on one line as separate occurrences.
    references: Vec<(String, String, usize)>,
}

struct Calls<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    types: &'tcx TypeckResults<'tcx>,
    caller: String,
    probe: &'a mut Probe,
}

impl<'tcx> Visitor<'tcx> for Calls<'_, 'tcx> {
    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        let call = match expr.kind {
            ExprKind::Call(callee, _) => compiler::function(self.types.expr_ty(callee))
                .map(|(def, args)| (def, args, callee.span)),
            ExprKind::MethodCall(segment, ..) => {
                self.types.type_dependent_def_id(expr.hir_id).map(|target| {
                    (
                        target,
                        Some(self.types.node_args(expr.hir_id)),
                        segment.ident.span,
                    )
                })
            }
            _ => None,
        };
        if let Some((declared, args, span)) = call {
            // A concrete receiver may select an override. A virtual or unresolved
            // generic call keeps its statically referenced trait declaration.
            let target = if let Some(args) = args
                && self.tcx.trait_of_assoc(declared).is_some()
                && let Ok(Some(instance)) = ty::Instance::try_resolve(
                    self.tcx,
                    ty::TypingEnv::post_analysis(self.tcx, expr.hir_id.owner.def_id),
                    declared,
                    args,
                )
                && let ty::InstanceKind::Item(def_id) = instance.def
            {
                def_id
            } else {
                declared
            };
            let span = span.source_callsite();
            let line = self.tcx.sess.source_map().lookup_char_pos(span.lo()).line;
            self.probe.references.push((
                self.caller.clone(),
                definition_path(self.tcx, target),
                line,
            ));
        }
        intravisit::walk_expr(self, expr);
    }
}

impl Callbacks for Probe {
    fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        // This diagnostic samples function bodies. It does not claim full workspace coverage.
        for owner in tcx.hir_body_owners() {
            if matches!(tcx.def_kind(owner), DefKind::Fn | DefKind::AssocFn) {
                let body = tcx.hir_body_owned_by(owner);
                Calls {
                    tcx,
                    types: tcx.typeck(owner),
                    caller: definition_path(tcx, owner.to_def_id()),
                    probe: self,
                }
                .visit_body(body);
            }
        }
        Compilation::Continue
    }
}

fn probe(source: &str, sysroot: &str, out_dir: &str) -> ExitCode {
    let args = [
        "cratelens-driver",
        "--crate-name",
        "cratelens_probe",
        "--crate-type=lib",
        "--edition=2024",
        "--emit=metadata",
        "--sysroot",
        sysroot,
        "--out-dir",
        out_dir,
        "--",
        source,
    ]
    .map(str::to_owned);

    let mut probe = Probe::default();
    let compilation = rustc_driver::catch_with_exit_code(|| {
        rustc_driver::run_compiler(&args, &mut probe);
    });
    if compilation != ExitCode::SUCCESS {
        return ExitCode::from(2);
    }

    probe.references.sort_unstable();
    let mut stdout = io::stdout().lock();
    for (caller, target, line) in probe.references {
        if let Err(err) = writeln!(stdout, "reference\t{caller}\t{target}\t{line}") {
            eprintln!("could not write reference: {err}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    let Ok(args) = args else {
        eprintln!("driver arguments must be valid Unicode");
        return ExitCode::from(3);
    };

    match args.as_slice() {
        [flag, rustc, arguments @ ..] if flag == "--workspace-rustc" => {
            workspace::compile(rustc, arguments)
        }
        [flag] if flag == "--identity" => {
            println!(
                "{} {} {} {}",
                env!("CRATELENS_RUSTC_COMMIT"),
                env!("CRATELENS_RUSTC_HOST"),
                env!("CARGO_PKG_VERSION"),
                include_str!("../../facts-version.txt").trim()
            );
            ExitCode::SUCCESS
        }
        [flag, source, sysroot_flag, sysroot, out_flag, out_dir]
            if flag == "--probe" && sysroot_flag == "--sysroot" && out_flag == "--out-dir" =>
        {
            probe(source, sysroot, out_dir)
        }
        _ => {
            eprintln!(
                "usage: cratelens-driver --identity | --probe SOURCE --sysroot PATH --out-dir DIR"
            );
            ExitCode::from(3)
        }
    }
}
