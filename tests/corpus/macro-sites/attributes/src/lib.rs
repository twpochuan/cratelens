use proc_macro::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};

#[proc_macro_attribute]
pub fn named(_: TokenStream, item: TokenStream) -> TokenStream {
    item
}

#[proc_macro_attribute]
pub fn wrap(_: TokenStream, item: TokenStream) -> TokenStream {
    let mut result: TokenStream = "identity!".parse().unwrap();
    result.extend([TokenTree::Group(Group::new(Delimiter::Brace, item))]);
    result
}

#[proc_macro_attribute]
pub fn keep(_: TokenStream, item: TokenStream) -> TokenStream {
    let mut tokens = item.into_iter();
    assert!(matches!(tokens.next(), Some(TokenTree::Punct(p)) if p.as_char() == '#'));
    assert!(matches!(tokens.next(), Some(TokenTree::Group(g)) if g.stream().to_string() == "test"));
    tokens.collect()
}

#[proc_macro_attribute]
pub fn unmark(options: TokenStream, item: TokenStream) -> TokenStream {
    // Remove the first nested function's test marker, with or without the original spans.
    let retained: TokenStream = item
        .into_iter()
        .map(|token| match token {
            TokenTree::Group(body) if body.delimiter() == Delimiter::Brace => {
                let mut group =
                    Group::new(Delimiter::Brace, keep(TokenStream::new(), body.stream()));
                group.set_span(body.span());
                TokenTree::Group(group)
            }
            other => other,
        })
        .collect();
    if options.is_empty() {
        retained
    } else {
        retained.to_string().parse().unwrap()
    }
}

#[proc_macro_attribute]
pub fn test(_: TokenStream, item: TokenStream) -> TokenStream {
    item.into_iter()
        .map(|token| match token {
            TokenTree::Ident(name) if name.to_string() == "rename_me" => {
                TokenTree::Ident(Ident::new("renamed", Span::call_site()))
            }
            other => other,
        })
        .collect()
}
