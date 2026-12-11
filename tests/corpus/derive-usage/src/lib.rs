use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Used {
    pub value: usize,
}

pub trait Inspect {
    fn inspect(&self);
}

pub fn unit_test_only() {}
pub fn helper_only() {}
pub fn integration_only() {}

#[test]
fn unit_test() {
    unit_test_only();
}

#[cfg(test)]
mod tests {
    fn helper() {
        super::helper_only();
    }

    #[test]
    fn through_helper() {
        helper();
    }
}
