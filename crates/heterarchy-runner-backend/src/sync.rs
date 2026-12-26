//! Poison-tolerant locking for state that stays valid when a holder panics.

use std::sync::{Mutex, MutexGuard, PoisonError};

pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
