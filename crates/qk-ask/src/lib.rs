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
//! - Every address, name, number and file in the suggestion must be a word the
//!   person typed, and the command is built from the person's spelling of it,
//!   not the model's. The model cannot introduce a server or a path.
//! - A value is one plain ASCII word: no spaces, no shell characters, no
//!   leading hyphen. The command line built from it is still parsed by the same
//!   parser as a typed command, and is never given to a shell.
//! - Nothing the model wrote is repeated to the person. A refusal says what
//!   kind of thing was wrong, never the thing itself: a "value" can be a
//!   sentence in disguise.
//!
//! Whether a server is protected is never the model's to say. That comes from
//! the command, which behaves exactly as if the person had typed it.

use std::collections::HashMap;
use std::fmt;
use std::net::Ipv6Addr;

use serde_json::{json, Map, Value};

/// The longest sentence passed to an assistant, in characters and in bytes.
const SENTENCE_CHARS: usize = 2000;
const SENTENCE_BYTES: usize = 4 * SENTENCE_CHARS;
/// The longest reply read from an assistant, in bytes.
pub const REPLY_LIMIT: usize = 64 * 1024;
/// The longest single value in a suggestion, in bytes.
const VALUE_LIMIT: usize = 255;

/// A command QuantumKit is willing to run for the person, once they agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// The command line, without the program name: `["scan", "shop.example.com"]`.
    pub args: Vec<String>,
    /// What the command does, in QuantumKit's own words. Made only of fixed
    /// text: nothing from the model or the sentence is in it.
    pub what_it_does: String,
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
    /// The suggestion mentions something of this kind ("a server address",
    /// "a port") that the person did not type. The value itself is not kept:
    /// it came from the model and must not be shown.
    NotInYourWords(&'static str),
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
            Refusal::NotInYourWords(kind) => write!(
                f,
                "the assistant suggested {kind} that is not in what you typed. Nothing was run. Write the exact server, port or file in your request"
            ),
            Refusal::Sentence(why) => write!(f, "that request cannot be used: {why}"),
        }
    }
}

fn not_understood(why: impl Into<String>) -> Refusal {
    Refusal::NotUnderstood(why.into())
}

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
    if sentence.len() > SENTENCE_BYTES || sentence.chars().count() > SENTENCE_CHARS {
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

/// True for an address on this machine.
fn is_this_machine(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// True when a word could be the name or address of a machine: it is
/// `localhost`, or it has a dot or a colon in it. A model that puts an
/// ordinary word of the sentence ("protected", "please", "3000") where a
/// server belongs has misread the sentence.
fn looks_like_a_machine(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let without_scheme = ["https://", "http://", "ssh://"]
        .iter()
        .find_map(|scheme| lower.strip_prefix(scheme))
        .unwrap_or(&lower);
    let host = without_scheme.split('/').next().unwrap_or(without_scheme);
    if host == "localhost" || host.starts_with("localhost:") {
        return true;
    }
    host.contains('.') || host.contains(':')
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
    let not_a_machine =
        || not_understood("what it gave as the server is not a server name or address");

    let found = match name.as_str() {
        "check_server" => {
            let address = arguments.word("address", "a server address")?;
            if !looks_like_a_machine(&address) {
                return Err(not_a_machine());
            }
            let ssh = arguments.choice("kind", &["website", "ssh"])? == Some(1);
            let has_scheme = address.contains("://");
            let is_ssh_address = address.to_ascii_lowercase().starts_with("ssh://");
            let target = match (ssh, has_scheme) {
                (false, _) => address,
                (true, false) => format!("ssh://{address}"),
                (true, true) if is_ssh_address => address,
                (true, true) => {
                    return Err(not_understood("it gave a web address for an SSH server"))
                }
            };
            let what_it_does = if ssh || is_ssh_address {
                "Reads what that SSH server offers to clients and reports whether it is protected against quantum computers. It does not log in. Changes nothing."
            } else {
                "Makes a few test connections to that website's server and reports whether it is protected against quantum computers. Changes nothing."
            };
            Suggestion {
                args: vec!["scan".to_string(), target],
                what_it_does: what_it_does.to_string(),
                changes_something: false,
            }
        }
        "protect_application" | "check_protection" => {
            let port = arguments.port("port")?;
            let host = match arguments.optional_word("host", "a machine")? {
                None => "127.0.0.1".to_string(),
                Some(host) => {
                    let bare = host.trim_start_matches('[').trim_end_matches(']');
                    if host.contains('/') || !looks_like_a_machine(&host) {
                        return Err(not_a_machine());
                    }
                    // A colon belongs in a host only as part of an IPv6
                    // address. `name:port` here would be read as a name.
                    match (host.contains(':'), bare.parse::<Ipv6Addr>().is_ok()) {
                        (false, _) => host,
                        (true, true) => format!("[{bare}]"),
                        (true, false) => return Err(not_a_machine()),
                    }
                }
            };
            let certificate = arguments.optional_word("certificate", "a certificate file")?;
            let private_key = arguments.optional_word("private_key", "a private key file")?;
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
            let mut what_it_does = String::new();
            if protect {
                what_it_does.push_str(
                    "Starts a proxy on this machine, on port 8443, in front of your application. Clients that connect to the proxy get post-quantum protection. Other machines on your network will be able to reach your application through it.",
                );
                if trial {
                    what_it_does.push_str(
                        " It uses a trial certificate that clients cannot verify, so it is for trying out only.",
                    );
                }
                if !is_this_machine(&host) {
                    what_it_does.push_str(
                        " Your application is on another machine, and the connection from the proxy to it is not encrypted.",
                    );
                }
                what_it_does.push_str(" It keeps running until you stop it with Ctrl-C.");
            } else {
                what_it_does.push_str(
                    "Checks a proxy set-up with real connections and reports what is fine and what is not. Changes nothing.",
                );
                if trial {
                    what_it_does.push_str(
                        " No certificate file was named, so it checks the set-up as if it used the trial certificate. If your proxy has a real certificate, the warning about a trial certificate will not apply to you: name the certificate and key files in your request instead.",
                    );
                }
            }
            Suggestion {
                args,
                what_it_does,
                changes_something: protect,
            }
        }
        "create_authority" => {
            let directory = arguments.word("directory", "a directory")?;
            Suggestion {
                args: vec![
                    "pki".to_string(),
                    "init".to_string(),
                    "--dir".to_string(),
                    directory,
                ],
                what_it_does: "Creates a private certificate authority in that directory, making the directory if it is not there: two new files. It never overwrites a file.".to_string(),
                changes_something: true,
            }
        }
        "issue_certificate" => {
            let directory = arguments.word("directory", "a directory")?;
            let certificate_name = arguments.word("name", "a host name")?;
            let output = arguments.word("output", "a file name")?;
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
                what_it_does: format!(
                    "Creates a {} certificate and its private key from the authority in that directory: two new files. It never overwrites a file.",
                    if client { "client" } else { "server" }
                ),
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
/// A reply with both lists is counted as a whole: one call in each is two.
fn single_call(reply: &Value) -> Result<(String, Map<String, Value>), Refusal> {
    let unreadable = || not_understood("its reply was not in a form QuantumKit reads");
    let mut calls: Vec<&Value> = Vec::new();
    match reply {
        Value::Array(listed) => calls.extend(listed),
        Value::Object(fields) => {
            let mut any_list = false;
            for key in ["function_calls", "tool_calls"] {
                if let Some(listed) = fields.get(key) {
                    calls.extend(listed.as_array().ok_or_else(unreadable)?);
                    any_list = true;
                }
            }
            if !any_list {
                if !fields.contains_key("name") {
                    return Err(unreadable());
                }
                calls.push(reply);
            }
        }
        _ => return Err(unreadable()),
    }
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

/// What the person typed, as the words a suggestion may use, each kept in the
/// spelling they typed it in.
struct Said {
    /// Lower-cased word → the spellings of it that were typed.
    words: HashMap<String, Vec<String>>,
}

impl Said {
    /// Every word of the sentence, and the parts of an address a word contains:
    /// `https://shop.example.com:8443/login` also gives `shop.example.com:8443`,
    /// `shop.example.com` and `8443`. Parts of a name are never given:
    /// `example.com` is not something a person who typed `shop.example.com` said.
    fn new(sentence: &str) -> Said {
        let mut said = Said {
            words: HashMap::new(),
        };
        for word in sentence.split_whitespace() {
            let word = word
                .trim_start_matches(['"', '\'', '(', '<', '`'])
                .trim_end_matches(['"', '\'', ')', '>', '`', ',', '.', ';', ':', '!', '?']);
            // Values are plain ASCII, so only an ASCII word can be one.
            if word.is_empty() || !word.is_ascii() {
                continue;
            }
            said.add(word);
            // Only a word written as an address (`https://…`) is taken apart at
            // its path. `certs/site.pem` is a file, and naming it is not naming
            // `certs`.
            let scheme_length = ["https://", "http://", "ssh://"]
                .iter()
                .find(|scheme| {
                    word.get(..scheme.len())
                        .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
                })
                .map(|scheme| scheme.len());
            let host_and_port = match scheme_length {
                Some(length) => {
                    let rest = &word[length..];
                    said.add(rest);
                    rest.split('/').next().unwrap_or(rest)
                }
                None if word.contains('/') => continue,
                None => word,
            };
            said.add(host_and_port);
            if let Some((host, port)) = host_and_port.rsplit_once(':') {
                let is_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
                // A bare IPv6 address is full of colons; only `[address]:port`
                // and `name:port` are a host and a port.
                let bracketed = host.starts_with('[') && host.ends_with(']');
                if is_port && (bracketed || !host.contains(':')) && !host.is_empty() {
                    said.add(host);
                    said.add(port);
                    if bracketed {
                        said.add(&host[1..host.len() - 1]);
                    }
                }
            }
        }
        said
    }

    fn add(&mut self, typed: &str) {
        if typed.is_empty() {
            return;
        }
        let spellings = self.words.entry(typed.to_ascii_lowercase()).or_default();
        if !spellings.iter().any(|spelling| spelling == typed) {
            spellings.push(typed.to_string());
        }
    }

    /// The person's own spelling of a word the model used, if they typed it.
    /// When they typed it in several spellings, the model's must be one of them.
    fn spelling(&self, value: &str) -> Option<&str> {
        let spellings = self.words.get(&value.to_ascii_lowercase())?;
        match spellings.as_slice() {
            [only] => Some(only),
            several => several.iter().find(|spelling| *spelling == value),
        }
        .map(String::as_str)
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

    /// A required value that is one plain word the person typed. `kind` is how
    /// a refusal describes it.
    fn word(&mut self, name: &str, kind: &'static str) -> Result<String, Refusal> {
        self.optional_word(name, kind)?
            .ok_or_else(|| not_understood("it left out something the command needs"))
    }

    fn optional_word(&mut self, name: &str, kind: &'static str) -> Result<Option<String>, Refusal> {
        let Some(value) = self.take(name) else {
            return Ok(None);
        };
        let Value::String(value) = value else {
            return Err(not_understood("a value was not text"));
        };
        // ASCII letters, digits and the punctuation of host names, addresses
        // and file paths. Nothing a shell or an option parser gives meaning
        // to, and no letter that looks like another or is drawn as a blank.
        let plain = value.len() <= VALUE_LIMIT
            && !value.starts_with('-')
            && value.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/' | '[' | ']')
            });
        if !plain {
            return Err(not_understood(
                "a value was not a plain name, address or file path",
            ));
        }
        // The command is built from what the person typed, in their spelling.
        match self.said.spelling(&value) {
            Some(typed) => Ok(Some(typed.to_string())),
            None => Err(Refusal::NotInYourWords(kind)),
        }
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
        if self.said.spelling(&port.to_string()).is_none() {
            return Err(Refusal::NotInYourWords("a port"));
        }
        Ok(port)
    }

    /// One of a fixed set of words, by position. This is the model's reading of
    /// the sentence, not something the person has to have typed, so the
    /// description shown to them says which was chosen.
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
