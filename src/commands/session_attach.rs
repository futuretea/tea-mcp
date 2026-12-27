use crate::bridge::stdio_attach::run_stdio_attach;
use crate::cli::SessionAttachArgs;
use crate::error::AppError;

use super::CommandContext;

pub(super) async fn run_attach(
    ctx: &CommandContext,
    args: SessionAttachArgs,
) -> Result<(), AppError> {
    if !args.stdio {
        return Err(AppError::usage(
            "`session attach` requires `--stdio`.",
            Some("Run `tea-mcp session attach <session> --stdio`.".into()),
        ));
    }
    let session = ctx.resolve_session(args.name.as_deref())?;
    run_stdio_attach(
        ctx.paths.clone(),
        session,
        ctx.timeout,
        ctx.store_choice.clone(),
    )
    .await
}
