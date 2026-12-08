use alloc::boxed::Box;
use core::any::Any;
use hashbrown::HashMap;

mod private {
    #[derive(Clone, PartialEq, Eq, Hash)]
    pub(super) struct Tid(core::any::TypeId);
    impl Tid {
        pub(super) fn of<T: core::any::Any + Clone + Send + Sync>() -> Self {
            Self(core::any::TypeId::of::<T>())
        }
    }
}
use private::Tid;

pub(crate) trait AnyCloneSendSync: Any + Send + Sync {
    fn clone_to_any(&self) -> Box<dyn AnyCloneSendSync>;
}
impl<T: Any + Clone + Send + Sync> AnyCloneSendSync for T {
    fn clone_to_any(&self) -> Box<dyn AnyCloneSendSync> {
        Box::new(self.clone())
    }
}
impl Clone for Box<dyn AnyCloneSendSync> {
    fn clone(&self) -> Self {
        (**self).clone_to_any()
    }
}

pub(crate) struct AnyMap {
    storage: HashMap<Tid, Box<dyn AnyCloneSendSync>>,
}

const GUARANTEED: &str = "guaranteed correct type by invariant";

impl AnyMap {
    pub(crate) fn new() -> Self {
        Self {
            storage: HashMap::new(),
        }
    }

    pub(crate) fn insert<T: Any + Clone + Send + Sync>(&mut self, v: T) -> Option<T> {
        let old: Box<dyn AnyCloneSendSync> = self.storage.insert(Tid::of::<T>(), Box::new(v))?;
        let old: Box<dyn Any> = old;
        Some(*old.downcast().expect(GUARANTEED))
    }

    pub(crate) fn get<T: Any + Clone + Send + Sync>(&self) -> Option<&T> {
        let v = self.storage.get(&Tid::of::<T>())?;
        Some((&**v as &dyn Any).downcast_ref().expect(GUARANTEED))
    }

    pub(crate) fn get_mut<T: Any + Clone + Send + Sync>(&mut self) -> Option<&mut T> {
        let v = self.storage.get_mut(&Tid::of::<T>())?;
        Some((&mut **v as &mut dyn Any).downcast_mut().expect(GUARANTEED))
    }

    #[expect(
        dead_code,
        reason = "currently unused, but perfectly reasonable to use in future"
    )]
    pub(crate) fn remove<T: Any + Clone + Send + Sync>(&mut self) -> Option<T> {
        let v: Box<dyn AnyCloneSendSync> = self.storage.remove(&Tid::of::<T>())?;
        let v: Box<dyn Any> = v;
        Some(*v.downcast().expect(GUARANTEED))
    }
}

impl Clone for AnyMap {
    fn clone(&self) -> Self {
        Self {
            storage: self.storage.clone(),
        }
    }
}
