use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{ToTokens, quote};
use syn::{
    Expr, FnArg, Ident, ItemFn, Pat, Token,
    parse::{Parse, ParseStream},
    parse_macro_input,
    punctuated::Punctuated,
    token,
};

#[derive(Debug, Clone)]
struct CapturedArg {
    source: CaptureSource,
    capture_mode: Option<CaptureMode>,
    value_expr: Option<Expr>,
}

#[derive(Debug, Clone)]
enum CaptureSource {
    Arg(Ident),
    SelfField(Ident),
    Self_,
}

#[derive(Debug, Clone, Copy)]
enum CaptureMode {
    Debug,
    Display,
}

impl Parse for CapturedArg {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let source = if input.peek(Token![self]) {
            input.parse::<token::SelfValue>()?;
            if input.peek(Token![.]) {
                input.parse::<Token![.]>()?;
                CaptureSource::SelfField(input.parse()?)
            } else {
                CaptureSource::Self_
            }
        } else {
            CaptureSource::Arg(input.parse()?)
        };
        let capture_mode = if input.peek(Token![:]) {
            input.parse::<Token![:]>()?;
            if input.peek(Token![?]) {
                input.parse::<Token![?]>()?;
                Some(CaptureMode::Debug)
            } else if input.peek(Token![%]) {
                input.parse::<Token![%]>()?;
                Some(CaptureMode::Display)
            } else {
                let ident: Ident = input.parse()?;
                match ident.to_string().as_str() {
                    "debug" => Some(CaptureMode::Debug),
                    "display" => Some(CaptureMode::Display),
                    other => {
                        return Err(syn::Error::new(
                            ident.span(),
                            format!(
                                "unknown capture mode `{other}`, expected `?`, `%`, `debug`, or `display`"
                            ),
                        ));
                    }
                }
            }
        } else {
            None
        };

        let value_expr = if input.peek(Token![=]) {
            match &source {
                CaptureSource::Arg(_) => {
                    input.parse::<Token![=]>()?;
                    Some(input.parse::<Expr>()?)
                }
                CaptureSource::SelfField(field) => {
                    return Err(syn::Error::new(
                        field.span(),
                        "`self.field = expr` is not valid; use `key = self.field` instead",
                    ));
                }
                CaptureSource::Self_ => {
                    return Err(syn::Error::new(
                        proc_macro2::Span::call_site(),
                        "`self = expr` is not valid; use `key = self` instead",
                    ));
                }
            }
        } else {
            None
        };

        Ok(CapturedArg {
            source,
            capture_mode,
            value_expr,
        })
    }
}

#[derive(Default)]
struct InstrumentArgs {
    level: Option<Ident>,
    fields: Option<Vec<CapturedArg>>,
    name: Option<String>,
    skip: Vec<Ident>,
    skip_all: bool,
}

impl Parse for InstrumentArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut args = InstrumentArgs::default();

        while !input.is_empty() {
            let key: Ident = input.parse()?;

            match key.to_string().as_str() {
                "level" => {
                    input.parse::<Token![=]>()?;
                    args.level = Some(input.parse()?);
                }
                "fields" => {
                    let content;
                    syn::parenthesized!(content in input);
                    let fields: Punctuated<CapturedArg, Token![,]> =
                        content.parse_terminated(CapturedArg::parse, Token![,])?;
                    args.fields = Some(fields.into_iter().collect());
                }
                "name" => {
                    input.parse::<Token![=]>()?;
                    let lit: syn::LitStr = input.parse()?;
                    args.name = Some(lit.value());
                }
                "skip" => {
                    let content;
                    syn::parenthesized!(content in input);
                    let skipped: Punctuated<Ident, Token![,]> =
                        content.parse_terminated(Ident::parse, Token![,])?;
                    args.skip = skipped.into_iter().collect();
                }
                "skip_all" => {
                    args.skip_all = true;
                }
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("unknown argument `{other}`"),
                    ));
                }
            }

            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(args)
    }
}

#[proc_macro_attribute]
pub fn instrument(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as InstrumentArgs);
    let input_fn = parse_macro_input!(item as ItemFn);

    instrument_impl(args, input_fn).into()
}

fn instrument_impl(args: InstrumentArgs, mut input_fn: ItemFn) -> TokenStream2 {
    let fn_name = &input_fn.sig.ident;
    let span_name = args.name.unwrap_or_else(|| fn_name.to_string());

    let level = args.level.map_or_else(
        || quote! { ::line_util_log::Level::Debug },
        |l| {
            let level_str = l.to_string().to_lowercase();
            match level_str.as_str() {
                "error" => quote! { ::line_util_log::Level::Error },
                "warn" => quote! { ::line_util_log::Level::Warn },
                "info" => quote! { ::line_util_log::Level::Info },
                "debug" => quote! { ::line_util_log::Level::Debug },
                "trace" => quote! { ::line_util_log::Level::Trace },
                _ => quote! { ::line_util_log::Level::#l },
            }
        },
    );

    let fn_args: Vec<(Ident, bool)> = input_fn
        .sig
        .inputs
        .iter()
        .filter_map(|arg| {
            if let FnArg::Typed(pat_type) = arg
                && let Pat::Ident(pat_ident) = &*pat_type.pat
            {
                let is_ref = matches!(&*pat_type.ty, syn::Type::Reference(_));
                return Some((pat_ident.ident.clone(), is_ref));
            }
            None
        })
        .collect();

    let captured_fields: Vec<CapturedArg> = if args.skip_all {
        Vec::new()
    } else if let Some(fields) = args.fields {
        fields
    } else {
        fn_args
            .iter()
            .filter(|(name, _)| !args.skip.iter().any(|s| s == name))
            .map(|(name, _)| CapturedArg {
                source: CaptureSource::Arg(name.clone()),
                capture_mode: None,
                value_expr: None,
            })
            .collect()
    };

    let span_creation = if captured_fields.is_empty() {
        quote! {
            let __line_span = ::line_util_log::span!(#level, #span_name);
        }
    } else {
        let field_tokens: Vec<TokenStream2> = captured_fields
            .iter()
            .map(|arg| {
                let mode_token = match arg.capture_mode.unwrap_or(CaptureMode::Debug) {
                    CaptureMode::Debug => quote! { :? },
                    CaptureMode::Display => quote! { :% },
                };
                if let Some(expr) = &arg.value_expr {
                    let CaptureSource::Arg(key) = &arg.source else {
                        unreachable!("parser rejects self/self.field with = expr")
                    };
                    quote! { #key #mode_token = #expr }
                } else {
                    match &arg.source {
                        CaptureSource::Arg(name) => quote! { #name #mode_token },
                        CaptureSource::SelfField(name) => {
                            quote! { #name #mode_token = self.#name }
                        }
                        CaptureSource::Self_ => quote! { self_ #mode_token = &self },
                    }
                }
            })
            .collect();

        quote! {
            let __line_span = ::line_util_log::span!(#level, #span_name, #(#field_tokens),*);
        }
    };

    let original_body = &input_fn.block;
    let new_body: syn::Block = syn::parse_quote! {
        {
            #span_creation
            #original_body
        }
    };

    input_fn.block = Box::new(new_body);

    input_fn.into_token_stream()
}
