use proc_macro::{Ident, Span, TokenStream, TokenTree};

#[proc_macro_attribute]
pub fn named(_: TokenStream, item: TokenStream) -> TokenStream {
    item
}

#[proc_macro_attribute]
pub fn keep(_: TokenStream, item: TokenStream) -> TokenStream {
    let mut tokens = item.into_iter();
    assert!(matches!(tokens.next(), Some(TokenTree::Punct(p)) if p.as_char() == '#'));
    assert!(matches!(tokens.next(), Some(TokenTree::Group(g)) if g.stream().to_string() == "test"));
    tokens.collect()
}

#[proc_macro_attribute]
pub fn test(_: TokenStream, item: TokenStream) -> TokenStream {
    item
        .into_iter()
        .map(|token| match token {
            TokenTree::Ident(name) if name.to_string() == "rename_me" => {
                TokenTree::Ident(Ident::new("renamed", Span::call_site()))
            }
            other => other,
        })
        .collect()
}
