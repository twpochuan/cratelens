pub trait Action {
    fn perform(&self) {}
}

pub mod custom {
    pub struct Worker;

    impl super::Action for Worker {
        fn perform(&self) {}
    }

    impl Worker {
        pub fn prepare(&self) {}
    }
}

pub struct Inherited;
impl Action for Inherited {}

pub fn concrete(worker: &custom::Worker) {
    worker.prepare();
    worker.perform();
}

pub fn inherited(worker: &Inherited) {
    worker.perform();
}

pub fn generic<T: Action>(worker: &T) {
    worker.perform();
}

pub fn dynamic(worker: &dyn Action) {
    worker.perform();
}
