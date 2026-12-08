use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Scanout,
    Screenshot { path: String },
    Show,
    Hide,
    PresenterQuery,
    Key { code: u16, value: u8 },
    Rel { code: u16, value: i32 },
    RelMotion { dx: i32, dy: i32 },
    Abs { code: u16, value: i32 },
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed request line: {}", self.0)
    }
}
impl std::error::Error for ParseError {}

fn bad(detail: impl Into<String>) -> ParseError {
    ParseError(detail.into())
}

impl Request {
    pub fn parse(line: &str) -> Result<Self, ParseError> {
        let mut tokens = line.split_whitespace();
        let cmd = tokens.next().ok_or_else(|| bad("empty line"))?;
        match cmd {
            "scanout" => Ok(Self::Scanout),
            "screenshot" => {
                let path = tokens
                    .next()
                    .ok_or_else(|| bad("screenshot: missing path"))?;
                Ok(Self::Screenshot {
                    path: path.to_owned(),
                })
            }
            "show" => Ok(Self::Show),
            "hide" => Ok(Self::Hide),
            "presenter?" => Ok(Self::PresenterQuery),
            "key" => {
                let code = parse_tok(tokens.next(), "key: missing code")?;
                let value = parse_tok(tokens.next(), "key: missing value")?;
                Ok(Self::Key { code, value })
            }
            "rel" => {
                let code = parse_tok(tokens.next(), "rel: missing code")?;
                let value = parse_tok(tokens.next(), "rel: missing value")?;
                Ok(Self::Rel { code, value })
            }
            "relmotion" => {
                let dx = parse_tok(tokens.next(), "relmotion: missing dx")?;
                let dy = parse_tok(tokens.next(), "relmotion: missing dy")?;
                Ok(Self::RelMotion { dx, dy })
            }
            "abs" => {
                let code = parse_tok(tokens.next(), "abs: missing code")?;
                let value = parse_tok(tokens.next(), "abs: missing value")?;
                Ok(Self::Abs { code, value })
            }
            "ready" => Ok(Self::Ready),
            other => Err(bad(format!("unknown command {other:?}"))),
        }
    }

    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Scanout => "scanout".to_owned(),
            Self::Screenshot { path } => format!("screenshot {path}"),
            Self::Show => "show".to_owned(),
            Self::Hide => "hide".to_owned(),
            Self::PresenterQuery => "presenter?".to_owned(),
            Self::Key { code, value } => format!("key {code} {value}"),
            Self::Rel { code, value } => format!("rel {code} {value}"),
            Self::RelMotion { dx, dy } => format!("relmotion {dx} {dy}"),
            Self::Abs { code, value } => format!("abs {code} {value}"),
            Self::Ready => "ready".to_owned(),
        }
    }
}

fn parse_tok<T: std::str::FromStr>(tok: Option<&str>, ctx: &str) -> Result<T, ParseError> {
    tok.ok_or_else(|| bad(ctx))?
        .parse()
        .map_err(|_| bad(format!("{ctx}: not a valid number")))
}
