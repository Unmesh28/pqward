//! The checked half of the `ask` helper.
//!
//! A person types a sentence. A language model, which QuantumKit does not
//! contain and does not trust, is asked which of five actions the sentence
//! means. This crate decides what to do with the model's reply. It has no I/O
//! and runs nothing.
//!
//! The model is treated as a source of suggestions and nothing more:
//!
//! - It can only pick one of the five actions listed by [`tools_json`] and fill
//!   in that action's arguments. Anything else is refused.
//! - Every address, name, number and file in the suggestion must be something
//!   the person typed. The model cannot introduce a server or a path.
//! - A value is one plain word: no spaces, no shell characters, no leading
//!   hyphen. The command line built from it is still parsed by the same parser
//!   as a typed command, and is never given to a shell.
//! - No text from the model is repeated to the person, apart from values that
//!   have passed those checks.
//!
//! Whether a server is protected is never the model's to say. That comes from
//! the command, which behaves exactly as if the person had typed it.

use std::collections::HashSet;
use std::fmt;

use serde_json::{json, Map, Value};

/// The longest sentence passed to an assistant, in bytes.
const SENTENCE_LIMIT: usize = 2000;
/// The longest reply read from an assistant, in bytes.
pub const REPLY_LIMIT: usize = 64 * 1024;
/// The longest single value in a suggestion, in bytes.
const VALUE_LIMIT: usize = 255;

/// A command QuantumKit is willing to run for the person, once they agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// The command line, without the program name: `["scan", "shop.example.com"]`.
    pub args: Vec<String>,
    /// What the command does, in QuantumKit's own words.
    pub what_it_does: &'static str,
    /// True when the command starts something or writes files. Such a command
    /// is never run without the person saying yes.
    pub changes_something: bool,
}

/// Why no command is suggested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The assistant found no action that fits.
    NothingFound,
    /// The assistant suggested more than one action.
    Several,
    /// The reply was not a suggestion QuantumKit can use. The text is
    /// QuantumKit's own and safe to show.
    NotUnderstood(String),
    /// The suggestion mentions this value, which the person did not type.
    NotInYourWords(String),
    /// The sentence itself cannot be used.
    Sentence(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NothingFound => f.write_str(
                "the assistant did not find a QuantumKit command for that. Try naming the server, port or directory you mean",
            ),
            Refusal::Several => f.write_str(
                "the assistant suggested more than one command. Ask for one thing at a time",
            ),
            Refusal::NotUnderstood(why) => {
                write!(f, "the assistant's suggestion cannot be used: {why}")
            }
            Refusal::NotInYourWords(value) => write!(
                f,
                "the assistant suggested `{value}`, which is not in what you typed. Nothing was run. Write the exact server, port or file in your request"
            ),
            Refusal::Sentence(why) => write!(f, "that request cannot be used: {why}"),
        }
    }
}

fn not_understood(why: impl Into<String>) -> Refusal {
    Refusal::NotUnderstood(why.into())
}

const SCAN: &str =
    "Makes a few test connections to that server and reports whether it is protected. Changes nothing.";
const PROXY_TRIAL: &str = "Starts a proxy on this machine, on port 8443, that gives clients post-quantum protection and forwards them to your application. It uses a trial certificate that clients cannot verify, so it is for trying out only. It keeps running until you stop it with Ctrl-C.";
const PROXY: &str = "Starts a proxy on this machine, on port 8443, that gives clients post-quantum protection and forwards them to your application. It keeps running until you stop it with Ctrl-C.";
const DOCTOR: &str =
    "Checks a proxy setup with real connections and reports what is fine and what is not. Changes nothing.";
const AUTHORITY: &str =
    "Creates a private certificate authority in that directory: two new files. It never overwrites a file.";
const ISSUE: &str = "Creates a certificate and its private key from the authority in that directory: two new files. It never overwrites a file.";

/// The five actions, as the list of tools given to the assistant. The shape is
/// the common one (`type: function`), which the Needle runner also accepts.
pub fn tools_json() -> String {
    let text = |description: &str| json!({ "type": "string", "description": description });
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "type": "function",
            "function": {
                "name": name,
                "description": description,
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
            },
        })
    };
    let application = json!({
        "port": { "type": "integer", "description": "The port the application listens on." },
        "host": text("The machine the application runs on, if it is not this one."),
        "certificate": text("The certificate file to use, if one was named."),
        "private_key": text("The private key file to use, if one was named."),
    });
    json!([
        tool(
            "check_server",
            "Check whether a website or an SSH server is protected against quantum computers.",
            json!({
                "address": text("The server's name or address, exactly as written."),
                "kind": { "type": "string", "enum": ["website", "ssh"] },
            }),
            &["address"],
        ),
        tool(
            "protect_application",
            "Protect an application by starting a proxy in front of it.",
            application.clone(),
            &["port"],
        ),
        tool(
            "check_protection",
            "Check that the proxy protecting an application is set up and working.",
            application,
            &["port"],
        ),
        tool(
            "create_authority",
            "Create a private certificate authority for certificates between your own systems.",
            json!({ "directory": text("The directory to create the authority in.") }),
            &["directory"],
        ),
        tool(
            "issue_certificate",
            "Issue a certificate for a server or a client from a private certificate authority.",
            json!({
                "directory": text("The directory holding the authority."),
                "name": text("The host name the certificate is for."),
                "output": text("The file name to write the certificate under."),
                "use": { "type": "string", "enum": ["server", "client"] },
            }),
            &["directory", "name", "output"],
        ),
    ])
    .to_string()
}

/// Check a sentence before it is given to an assistant.
pub fn check_sentence(sentence: &str) -> Result<(), Refusal> {
    let refuse = |why: &str| Err(Refusal::Sentence(why.to_string()));
    let trimmed = sentence.trim();
    if trimmed.is_empty() {
        return refuse("it is empty. Say what you want to do, for example: check whether shop.example.com is protected");
    }
    if sentence.len() > SENTENCE_LIMIT {
        return refuse("it is longer than 2,000 characters");
    }
    // It is passed to the assistant program as the value of an option. One that
    // looks like an option itself could change how that program behaves.
    if trimmed.starts_with('-') {
        return refuse("it begins with a hyphen");
    }
    if sentence.chars().any(|c| c.is_control() && c != '\t') {
        return refuse("it contains a line break or another control character");
    }
    Ok(())
}

/// Turn an assistant's reply into a suggestion, or say why not.
pub fn suggestion(reply: &[u8], sentence: &str) -> Result<Suggestion, Refusal> {
    check_sentence(sentence)?;
    if reply.len() > REPLY_LIMIT {
        return Err(not_understood("its reply was too long"));
    }
    let reply: Value = serde_json::from_slice(reply)
        .map_err(|_| not_understood("its reply was not in a form QuantumKit reads"))?;
    let (name, arguments) = single_call(&reply)?;
    let said = Said::new(sentence);
    let mut arguments = Arguments {
        fields: arguments,
        said: &said,
    };

    let found = match name.as_str() {
        "check_server" => {
            let address = arguments.word("address")?;
            let ssh = arguments.choice("kind", &["website", "ssh"])? == Some(1);
            let target = match (ssh, address.contains("://")) {
                (false, _) => address,
                (true, false) => format!("ssh://{address}"),
                (true, true) if address.starts_with("ssh://") => address,
                (true, true) => {
                    return Err(not_understood("it gave a web address for an SSH server"))
                }
            };
            Suggestion {
                args: vec!["scan".to_string(), target],
                what_it_does: SCAN,
                changes_something: false,
            }
        }
        "protect_application" | "check_protection" => {
            let port = arguments.port("port")?;
            let host = arguments
                .optional_word("host")?
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let host = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host
            };
            let certificate = arguments.optional_word("certificate")?;
            let private_key = arguments.optional_word("private_key")?;
            let protect = name == "protect_application";
            let mut args = vec![
                if protect { "proxy" } else { "doctor" }.to_string(),
                "--to".to_string(),
                format!("http://{host}:{port}"),
            ];
            let trial = match (certificate, private_key) {
                (Some(certificate), Some(private_key)) => {
                    args.extend(["--cert".to_string(), certificate, "--key".to_string(), private_key]);
                    false
                }
                (None, None) => {
                    args.push("--dev-cert".to_string());
                    true
                }
                _ => {
                    return Err(not_understood(
                        "a certificate and its private key are needed together, and it gave one of them",
                    ))
                }
            };
            Suggestion {
                args,
                what_it_does: match (protect, trial) {
                    (true, true) => PROXY_TRIAL,
                    (true, false) => PROXY,
                    (false, _) => DOCTOR,
                },
                changes_something: protect,
            }
        }
        "create_authority" => {
            let directory = arguments.word("directory")?;
            Suggestion {
                args: vec![
                    "pki".to_string(),
                    "init".to_string(),
                    "--dir".to_string(),
                    directory,
                ],
                what_it_does: AUTHORITY,
                changes_something: true,
            }
        }
        "issue_certificate" => {
            let directory = arguments.word("directory")?;
            let certificate_name = arguments.word("name")?;
            let output = arguments.word("output")?;
            let client = arguments.choice("use", &["server", "client"])? == Some(1);
            let mut args = vec![
                "pki".to_string(),
                "issue".to_string(),
                "--dir".to_string(),
                directory,
                "--name".to_string(),
                certificate_name,
                "--out".to_string(),
                output,
            ];
            if client {
                args.push("--client".to_string());
            }
            Suggestion {
                args,
                what_it_does: ISSUE,
                changes_something: true,
            }
        }
        _ => {
            return Err(not_understood(
                "it named an action that QuantumKit does not have",
            ))
        }
    };
    arguments.nothing_left()?;
    Ok(found)
}

/// The one call in a reply: its name and its arguments.
///
/// Three shapes are read: `{"function_calls": [...]}` (the Needle runner),
/// `{"tool_calls": [{"function": {...}}]}` (the common chat format, where the
/// arguments may be a JSON string), and a bare call or a bare list of calls.
fn single_call(reply: &Value) -> Result<(String, Map<String, Value>), Refusal> {
    let unreadable = || not_understood("its reply was not in a form QuantumKit reads");
    let calls: Vec<&Value> = match reply {
        Value::Array(calls) => calls.iter().collect(),
        Value::Object(fields) => {
            if let Some(calls) = fields.get("function_calls").or(fields.get("tool_calls")) {
                calls.as_array().ok_or_else(unreadable)?.iter().collect()
            } else if fields.contains_key("name") {
                vec![reply]
            } else {
                return Err(unreadable());
            }
        }
        _ => return Err(unreadable()),
    };
    let call = match calls.as_slice() {
        [] => return Err(Refusal::NothingFound),
        [call] => *call,
        _ => return Err(Refusal::Several),
    };
    // The chat format wraps the call in `function`.
    let call = call.get("function").unwrap_or(call);
    let name = call
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(unreadable)?;
    let arguments = match call.get("arguments") {
        Some(Value::Object(fields)) => fields.clone(),
        Some(Value::String(text)) => match serde_json::from_str(text) {
            Ok(Value::Object(fields)) => fields,
            _ => return Err(unreadable()),
        },
        _ => return Err(unreadable()),
    };
    Ok((name.to_string(), arguments))
}

/// What the person typed, as the set of words a suggestion may use.
struct Said {
    words: HashSet<String>,
}

impl Said {
    /// Every word of the sentence, and the parts of an address a word contains:
    /// `https://shop.example.com:8443/login` also gives `shop.example.com:8443`,
    /// `shop.example.com` and `8443`. Parts of a name are never given:
    /// `example.com` is not something a person who typed `shop.example.com` said.
    fn new(sentence: &str) -> Said {
        let mut words = HashSet::new();
        for word in sentence.split_whitespace() {
            let word = word.to_lowercase();
            let word = word
                .trim_start_matches(['"', '\'', '(', '<', '`'])
                .trim_end_matches(['"', '\'', ')', '>', '`', ',', '.', ';', ':', '!', '?']);
            if word.is_empty() {
                continue;
            }
            words.insert(word.to_string());
            // Only a word written as an address (`https://…`) is taken apart at
            // its path. `certs/site.pem` is a file, and naming it is not naming
            // `certs`.
            let host_and_port = match ["https://", "http://", "ssh://"]
                .iter()
                .find_map(|scheme| word.strip_prefix(scheme))
            {
                Some(rest) => {
                    words.insert(rest.to_string());
                    rest.split('/').next().unwrap_or(rest)
                }
                None if word.contains('/') => continue,
                None => word,
            };
            words.insert(host_and_port.to_string());
            if let Some((host, port)) = host_and_port.rsplit_once(':') {
                let is_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
                // A bare IPv6 address is full of colons; only `[address]:port`
                // and `name:port` are a host and a port.
                let bracketed = host.starts_with('[') && host.ends_with(']');
                if is_port && (bracketed || !host.contains(':')) && !host.is_empty() {
                    words.insert(host.to_string());
                    words.insert(port.to_string());
                    if bracketed {
                        words.insert(host[1..host.len() - 1].to_string());
                    }
                }
            }
        }
        Said { words }
    }

    fn contains(&self, value: &str) -> bool {
        self.words.contains(&value.to_lowercase())
    }
}

/// The arguments of the call, taken out one by one so that anything left over
/// is noticed.
struct Arguments<'a> {
    fields: Map<String, Value>,
    said: &'a Said,
}

impl Arguments<'_> {
    /// An optional value counts as absent when it is missing, null or empty:
    /// models often fill in an empty string for something that was not said.
    fn take(&mut self, name: &str) -> Option<Value> {
        match self.fields.remove(name) {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if text.is_empty() => None,
            other => other,
        }
    }

    /// A required value that is one plain word the person typed.
    fn word(&mut self, name: &str) -> Result<String, Refusal> {
        self.optional_word(name)?
            .ok_or_else(|| not_understood("it left out something the command needs"))
    }

    fn optional_word(&mut self, name: &str) -> Result<Option<String>, Refusal> {
        let Some(value) = self.take(name) else {
            return Ok(None);
        };
        let Value::String(value) = value else {
            return Err(not_understood("a value was not text"));
        };
        // Letters, digits and the punctuation of host names, addresses and
        // file paths. Nothing a shell or an option parser gives meaning to.
        let plain = value.len() <= VALUE_LIMIT
            && !value.starts_with('-')
            && value.chars().all(|c| {
                c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/' | '[' | ']')
            });
        if !plain {
            return Err(not_understood(
                "a value was not a plain name, address or file path",
            ));
        }
        if !self.said.contains(&value) {
            return Err(Refusal::NotInYourWords(value));
        }
        Ok(Some(value))
    }

    /// A port: a whole number from 1 to 65535 that the person typed.
    fn port(&mut self, name: &str) -> Result<u16, Refusal> {
        let wrong = || not_understood("the port was not a whole number from 1 to 65535");
        let port = match self.take(name) {
            Some(Value::Number(number)) => number.as_u64().ok_or_else(wrong)?,
            Some(Value::String(text)) if text.bytes().all(|b| b.is_ascii_digit()) => {
                text.parse::<u64>().map_err(|_| wrong())?
            }
            Some(_) => return Err(wrong()),
            None => return Err(not_understood("it left out something the command needs")),
        };
        let port = u16::try_from(port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(wrong)?;
        if !self.said.contains(&port.to_string()) {
            return Err(Refusal::NotInYourWords(port.to_string()));
        }
        Ok(port)
    }

    /// One of a fixed set of words, by position. The model's reading of the
    /// sentence, not something the person has to have typed; the command shown
    /// to them makes the choice visible.
    fn choice(&mut self, name: &str, options: &[&str]) -> Result<Option<usize>, Refusal> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::String(chosen)) => options
                .iter()
                .position(|option| *option == chosen)
                .map(Some)
                .ok_or_else(|| not_understood("it chose an option that does not exist")),
            Some(_) => Err(not_understood("a value was not text")),
        }
    }

    fn nothing_left(&self) -> Result<(), Refusal> {
        if self.fields.values().all(Value::is_null) {
            Ok(())
        } else {
            Err(not_understood(
                "it added something the command does not take",
            ))
        }
    }
}
