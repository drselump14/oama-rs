mod auth;
mod config;
mod http;
mod log;
mod pkce;
mod secrets;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "oama",
    version = concat!("version ", env!("CARGO_PKG_VERSION"), " (rust)\nCopyright (c) 2022-2025, Peter Dobsan"),
    about = "oama - OAuth credential MAnager with store/lookup, renewal, authorization.",
    long_about = "Oama is an OAuth credential manager providing store/lookup, automatic renewal and \
authorization operations. The credentials are stored either by a keyring service or in files \
encrypted by GnuPG. Oama is useful for IMAP/SMTP or other network clients which cannot authorize \
and renew OAuth tokens on their own.",
    arg_required_else_help = true
)]
struct Cli {
    /// Configuration file
    #[arg(short, long, global = true, value_name = "<config>", default_value = config::DEFAULT_CONFIG_ARG)]
    config: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Get the access token for email
    Access {
        #[arg(value_name = "<email>")]
        email: String,
    },
    /// Show current credentials for email
    Show {
        #[arg(value_name = "<email>")]
        email: String,
    },
    /// Renew the access token of email
    Renew {
        #[arg(value_name = "<email>")]
        email: String,
    },
    /// Authorize OAuth2 for service/email
    Authorize {
        #[arg(value_name = "<service>")]
        service: String,
        #[arg(value_name = "<email>")]
        email: String,
        /// Don't pass login hint
        #[arg(long)]
        nohint: bool,
        /// Use OAuth device code flow (RFC 8628)
        #[arg(long)]
        device: bool,
        /// Automatically open the authorization URL in your default browser
        #[arg(short, long)]
        open: bool,
    },
    /// Print the current runtime environment
    Printenv,
    /// Print the default config template
    Template,
}

fn main() {
    unsafe {
        libc::umask(0o077);
    }
    log::init();
    let cli = Cli::parse();

    if let Command::Template = cli.command {
        print!("{}", config::initial_config());
        return;
    }

    let env = config::Environment::load(&cli.config).unwrap_or_else(|e| log::fatal("loadEnvironment", &e));

    let res = match cli.command {
        Command::Access { email } => auth::get_email_auth(&env, &email),
        Command::Show { email } => auth::show_creds(&env, &email),
        Command::Renew { email } => auth::force_renew(&env, &email),
        Command::Authorize { service, email, nohint, device, open } => {
            auth::authorize_email(&env, &service, &email, nohint, device, open)
        }
        Command::Printenv => env.pprint(),
        Command::Template => unreachable!(),
    };
    if let Err(e) = res {
        log::fatal("oama", &e);
    }
}
