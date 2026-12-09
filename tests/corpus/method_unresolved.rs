pub struct Reader;
pub struct Writer;

impl Writer {
    pub fn missing_on_reader(&self) {}
}

pub fn work(receiver: &Reader) {
    receiver.missing_on_reader();
}
