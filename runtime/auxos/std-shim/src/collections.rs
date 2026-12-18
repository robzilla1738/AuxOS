//! Deterministic single-threaded associative collections.
//!
//! `BTreeMap`/`VecDeque`/`BinaryHeap` are re-exported from `alloc`. `HashMap`/`HashSet` are
//! small insertion-ordered associative containers with the std API surface Rune's lower
//! crates use; insertion order makes iteration deterministic across cold boots.

use alloc_crate::vec::Vec;
use core::fmt;
use core::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use core::iter::FromIterator;
use core::marker::PhantomData;
use core::ops::Index;

pub use alloc_crate::collections::{BTreeMap, BTreeSet, BinaryHeap, LinkedList, VecDeque};

/// Deterministic FNV-1a hasher used by the default `RandomState` replacement.
#[derive(Clone, Debug, Default)]
pub struct DefaultHasher {
    hash: u64,
}

impl DefaultHasher {
    pub const fn new() -> Self {
        Self {
            hash: 0xcbf2_9ce4_8422_2325,
        }
    }
}

impl Hasher for DefaultHasher {
    fn finish(&self) -> u64 {
        self.hash
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.hash;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.hash = h;
    }
}

/// Deterministic replacement for `std::collections::hash_map::RandomState`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RandomState;

impl RandomState {
    pub const fn new() -> Self {
        Self
    }
}

impl BuildHasher for RandomState {
    type Hasher = DefaultHasher;
    fn build_hasher(&self) -> DefaultHasher {
        DefaultHasher::new()
    }
}

pub mod hash_map {
    use super::*;
    pub use super::{DefaultHasher, RandomState};

    pub struct Iter<'a, K, V> {
        pub(super) inner: core::slice::Iter<'a, (K, V)>,
    }

    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(k, v)| (k, v))
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for Iter<'_, K, V> {}
    impl<K, V> DoubleEndedIterator for Iter<'_, K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            self.inner.next_back().map(|(k, v)| (k, v))
        }
    }
    impl<K, V> Clone for Iter<'_, K, V> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    pub struct IterMut<'a, K, V> {
        pub(super) inner: core::slice::IterMut<'a, (K, V)>,
    }

    impl<'a, K, V> Iterator for IterMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(k, v)| (&*k, v))
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for IterMut<'_, K, V> {}
    impl<K, V> DoubleEndedIterator for IterMut<'_, K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            self.inner.next_back().map(|(k, v)| (&*k, v))
        }
    }

    pub struct IntoIter<K, V> {
        pub(super) inner: alloc_crate::vec::IntoIter<(K, V)>,
    }

    impl<K, V> Iterator for IntoIter<K, V> {
        type Item = (K, V);
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for IntoIter<K, V> {}
    impl<K, V> DoubleEndedIterator for IntoIter<K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            self.inner.next_back()
        }
    }

    pub struct Keys<'a, K, V> {
        pub(super) inner: Iter<'a, K, V>,
    }

    impl<'a, K, V> Iterator for Keys<'a, K, V> {
        type Item = &'a K;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(k, _)| k)
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for Keys<'_, K, V> {}
    impl<K, V> DoubleEndedIterator for Keys<'_, K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            self.inner.next_back().map(|(k, _)| k)
        }
    }
    impl<K, V> Clone for Keys<'_, K, V> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    pub struct Values<'a, K, V> {
        pub(super) inner: Iter<'a, K, V>,
    }

    impl<'a, K, V> Iterator for Values<'a, K, V> {
        type Item = &'a V;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(_, v)| v)
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for Values<'_, K, V> {}
    impl<K, V> DoubleEndedIterator for Values<'_, K, V> {
        fn next_back(&mut self) -> Option<Self::Item> {
            self.inner.next_back().map(|(_, v)| v)
        }
    }
    impl<K, V> Clone for Values<'_, K, V> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    pub struct ValuesMut<'a, K, V> {
        pub(super) inner: IterMut<'a, K, V>,
    }

    impl<'a, K, V> Iterator for ValuesMut<'a, K, V> {
        type Item = &'a mut V;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(_, v)| v)
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for ValuesMut<'_, K, V> {}

    pub struct Drain<'a, K, V> {
        pub(super) inner: alloc_crate::vec::IntoIter<(K, V)>,
        pub(super) marker: PhantomData<&'a mut ()>,
    }

    impl<K, V> Iterator for Drain<'_, K, V> {
        type Item = (K, V);
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }

    impl<K, V> ExactSizeIterator for Drain<'_, K, V> {}

    pub struct OccupiedEntry<'a, K, V> {
        pub(super) entries: &'a mut Vec<(K, V)>,
        pub(super) index: usize,
    }

    impl<'a, K, V> OccupiedEntry<'a, K, V> {
        pub fn get(&self) -> &V {
            &self.entries[self.index].1
        }
        pub fn get_mut(&mut self) -> &mut V {
            &mut self.entries[self.index].1
        }
        pub fn key(&self) -> &K {
            &self.entries[self.index].0
        }
        pub fn into_mut(self) -> &'a mut V {
            &mut self.entries[self.index].1
        }
        pub fn insert(&mut self, value: V) -> V {
            core::mem::replace(&mut self.entries[self.index].1, value)
        }
        pub fn remove(self) -> V {
            self.entries.remove(self.index).1
        }
        pub fn remove_entry(self) -> (K, V) {
            self.entries.remove(self.index)
        }
    }

    pub struct VacantEntry<'a, K, V> {
        pub(super) entries: &'a mut Vec<(K, V)>,
        pub(super) key: K,
    }

    impl<'a, K, V> VacantEntry<'a, K, V> {
        pub fn key(&self) -> &K {
            &self.key
        }
        pub fn into_key(self) -> K {
            self.key
        }
        pub fn insert(self, value: V) -> &'a mut V {
            self.entries.push((self.key, value));
            match self.entries.last_mut() {
                Some((_, v)) => v,
                None => abort(),
            }
        }
    }

    pub enum Entry<'a, K, V> {
        Occupied(OccupiedEntry<'a, K, V>),
        Vacant(VacantEntry<'a, K, V>),
    }

    impl<'a, K, V> Entry<'a, K, V> {
        pub fn or_insert(self, default: V) -> &'a mut V {
            match self {
                Entry::Occupied(o) => o.into_mut(),
                Entry::Vacant(v) => v.insert(default),
            }
        }
        pub fn or_insert_with<F: FnOnce() -> V>(self, default: F) -> &'a mut V {
            match self {
                Entry::Occupied(o) => o.into_mut(),
                Entry::Vacant(v) => v.insert(default()),
            }
        }
        pub fn or_insert_with_key<F: FnOnce(&K) -> V>(self, default: F) -> &'a mut V {
            match self {
                Entry::Occupied(o) => o.into_mut(),
                Entry::Vacant(v) => {
                    let value = default(&v.key);
                    v.insert(value)
                }
            }
        }
        pub fn or_default(self) -> &'a mut V
        where
            V: Default,
        {
            self.or_insert_with(V::default)
        }
        pub fn key(&self) -> &K {
            match self {
                Entry::Occupied(o) => o.key(),
                Entry::Vacant(v) => v.key(),
            }
        }
        pub fn and_modify<F: FnOnce(&mut V)>(mut self, f: F) -> Self {
            if let Entry::Occupied(o) = &mut self {
                f(o.get_mut());
            }
            self
        }
        pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V>
        where
            K: Clone,
        {
            match self {
                Entry::Occupied(mut o) => {
                    let _ = o.insert(value);
                    o
                }
                Entry::Vacant(v) => {
                    let key = v.key.clone();
                    let entries = v.entries;
                    entries.push((key, value));
                    let index = entries.len().saturating_sub(1);
                    OccupiedEntry { entries, index }
                }
            }
        }
    }

    #[cold]
    fn abort() -> ! {
        crate::process::abort()
    }
}

pub struct HashMap<K, V, S = RandomState> {
    entries: Vec<(K, V)>,
    hasher: S,
}

impl<K, V> HashMap<K, V, RandomState> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            hasher: RandomState,
        }
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            hasher: RandomState,
        }
    }
}

impl<K, V, S> HashMap<K, V, S> {
    pub const fn with_hasher(hasher: S) -> Self {
        Self {
            entries: Vec::new(),
            hasher,
        }
    }
    pub fn with_capacity_and_hasher(capacity: usize, hasher: S) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            hasher,
        }
    }
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    pub fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }
    pub fn shrink_to_fit(&mut self) {
        self.entries.shrink_to_fit();
    }
    pub fn shrink_to(&mut self, min_capacity: usize) {
        self.entries.shrink_to(min_capacity);
    }
    pub fn hasher(&self) -> &S {
        &self.hasher
    }
    pub fn iter(&self) -> hash_map::Iter<'_, K, V> {
        hash_map::Iter {
            inner: self.entries.iter(),
        }
    }
    pub fn iter_mut(&mut self) -> hash_map::IterMut<'_, K, V> {
        hash_map::IterMut {
            inner: self.entries.iter_mut(),
        }
    }
    pub fn keys(&self) -> hash_map::Keys<'_, K, V> {
        hash_map::Keys { inner: self.iter() }
    }
    pub fn values(&self) -> hash_map::Values<'_, K, V> {
        hash_map::Values { inner: self.iter() }
    }
    pub fn values_mut(&mut self) -> hash_map::ValuesMut<'_, K, V> {
        hash_map::ValuesMut {
            inner: self.iter_mut(),
        }
    }
    pub fn into_keys(self) -> alloc_crate::vec::IntoIter<K> {
        let keys: Vec<K> = self.entries.into_iter().map(|(k, _)| k).collect();
        keys.into_iter()
    }
    pub fn into_values(self) -> alloc_crate::vec::IntoIter<V> {
        let values: Vec<V> = self.entries.into_iter().map(|(_, v)| v).collect();
        values.into_iter()
    }
    pub fn extract_if<F: FnMut(&K, &mut V) -> bool>(
        &mut self,
        mut f: F,
    ) -> alloc_crate::vec::IntoIter<(K, V)> {
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for (k, mut v) in core::mem::take(&mut self.entries) {
            if f(&k, &mut v) {
                removed.push((k, v));
            } else {
                kept.push((k, v));
            }
        }
        self.entries = kept;
        removed.into_iter()
    }
    pub fn drain(&mut self) -> hash_map::Drain<'_, K, V> {
        let drained = core::mem::take(&mut self.entries);
        hash_map::Drain {
            inner: drained.into_iter(),
            marker: PhantomData,
        }
    }
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        let mut index = 0;
        while index < self.entries.len() {
            let keep = {
                let (key, value) = &mut self.entries[index];
                f(key, value)
            };
            if keep {
                index += 1;
            } else {
                let _ = self.entries.remove(index);
            }
        }
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> HashMap<K, V, S> {
    #[allow(clippy::manual_hash_one)]
    fn find<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<usize>
    where
        K: core::borrow::Borrow<Q>,
    {
        let mut hasher = self.hasher.build_hasher();
        key.hash(&mut hasher);
        let _ = hasher.finish();
        self.entries.iter().position(|(k, _)| {
            let borrowed: &Q = core::borrow::Borrow::borrow(k);
            borrowed == key
        })
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.find(&key) {
            Some(index) => Some(core::mem::replace(&mut self.entries[index].1, value)),
            None => {
                self.entries.push((key, value));
                None
            }
        }
    }

    pub fn entry(&mut self, key: K) -> hash_map::Entry<'_, K, V> {
        match self.find(&key) {
            Some(index) => hash_map::Entry::Occupied(hash_map::OccupiedEntry {
                entries: &mut self.entries,
                index,
            }),
            None => hash_map::Entry::Vacant(hash_map::VacantEntry {
                entries: &mut self.entries,
                key,
            }),
        }
    }
}

impl<K, V, S: BuildHasher> HashMap<K, V, S> {
    pub fn get<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Eq + Hash + core::borrow::Borrow<Q>,
    {
        self.find(key).map(|index| &self.entries[index].1)
    }
    pub fn get_mut<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Eq + Hash + core::borrow::Borrow<Q>,
    {
        match self.find(key) {
            Some(index) => Some(&mut self.entries[index].1),
            None => None,
        }
    }
    pub fn get_key_value<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Eq + Hash + core::borrow::Borrow<Q>,
    {
        self.find(key).map(|index| {
            let (k, v) = &self.entries[index];
            (k, v)
        })
    }
    pub fn contains_key<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> bool
    where
        K: Eq + Hash + core::borrow::Borrow<Q>,
    {
        self.find(key).is_some()
    }
    pub fn remove<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Eq + Hash + core::borrow::Borrow<Q>,
    {
        self.find(key).map(|index| self.entries.remove(index).1)
    }
    pub fn remove_entry<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Eq + Hash + core::borrow::Borrow<Q>,
    {
        self.find(key).map(|index| self.entries.remove(index))
    }
}

impl<K, V, S: Default> Default for HashMap<K, V, S> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            hasher: S::default(),
        }
    }
}

impl<K, V, S: Clone> Clone for HashMap<K, V, S>
where
    K: Clone,
    V: Clone,
{
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            hasher: self.hasher.clone(),
        }
    }
}

impl<K: fmt::Debug, V: fmt::Debug, S> fmt::Debug for HashMap<K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> FromIterator<(K, V)> for HashMap<K, V, S>
where
    S: Default,
{
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut map = Self::default();
        map.extend(iter);
        map
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> Extend<(K, V)> for HashMap<K, V, S> {
    fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, iter: T) {
        for (k, v) in iter {
            let _ = self.insert(k, v);
        }
    }
}

impl<K, V, S> IntoIterator for HashMap<K, V, S> {
    type Item = (K, V);
    type IntoIter = hash_map::IntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        hash_map::IntoIter {
            inner: self.entries.into_iter(),
        }
    }
}

impl<'a, K, V, S> IntoIterator for &'a HashMap<K, V, S> {
    type Item = (&'a K, &'a V);
    type IntoIter = hash_map::Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K, V, S> IntoIterator for &'a mut HashMap<K, V, S> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = hash_map::IterMut<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl<K: Eq + Hash, V, S: BuildHasher, Q> Index<&Q> for HashMap<K, V, S>
where
    K: core::borrow::Borrow<Q>,
    Q: Eq + Hash + ?Sized,
{
    type Output = V;
    fn index(&self, key: &Q) -> &V {
        match self.entries.iter().find(|(k, _)| k.borrow() == key) {
            Some((_, v)) => v,
            None => crate::process::abort(),
        }
    }
}

pub mod hash_set {
    use super::*;

    pub struct Iter<'a, K> {
        pub(super) inner: hash_map::Keys<'a, K, ()>,
    }

    impl<'a, K> Iterator for Iter<'a, K> {
        type Item = &'a K;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }
    impl<K> ExactSizeIterator for Iter<'_, K> {}

    pub struct IntoIter<K> {
        pub(super) inner: hash_map::IntoIter<K, ()>,
    }

    impl<K> Iterator for IntoIter<K> {
        type Item = K;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(k, _)| k)
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }
    impl<K> ExactSizeIterator for IntoIter<K> {}

    pub struct Drain<'a, K> {
        pub(super) inner: hash_map::Drain<'a, K, ()>,
    }

    impl<K> Iterator for Drain<'_, K> {
        type Item = K;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|(k, _)| k)
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.inner.size_hint()
        }
    }
}

pub struct HashSet<T, S = RandomState> {
    map: HashMap<T, (), S>,
}

impl<T> HashSet<T, RandomState> {
    pub const fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            map: HashMap::with_capacity(capacity),
        }
    }
}

impl<T, S> HashSet<T, S> {
    pub const fn with_hasher(hasher: S) -> Self {
        Self {
            map: HashMap::with_hasher(hasher),
        }
    }
    pub fn with_capacity_and_hasher(capacity: usize, hasher: S) -> Self {
        Self {
            map: HashMap::with_capacity_and_hasher(capacity, hasher),
        }
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn clear(&mut self) {
        self.map.clear();
    }
    pub fn iter(&self) -> hash_set::Iter<'_, T> {
        hash_set::Iter {
            inner: self.map.keys(),
        }
    }
    pub fn reserve(&mut self, additional: usize) {
        self.map.reserve(additional);
    }
    pub fn shrink_to_fit(&mut self) {
        self.map.shrink_to_fit();
    }
    pub fn shrink_to(&mut self, min_capacity: usize) {
        self.map.shrink_to(min_capacity);
    }
    pub fn retain<F: FnMut(&T) -> bool>(&mut self, mut f: F) {
        self.map.retain(|k, _| f(k));
    }
    pub fn drain(&mut self) -> hash_set::Drain<'_, T> {
        hash_set::Drain {
            inner: self.map.drain(),
        }
    }
}

impl<T: Eq + Hash, S: BuildHasher> HashSet<T, S> {
    pub fn insert(&mut self, value: T) -> bool {
        self.map.insert(value, ()).is_none()
    }
    pub fn capacity(&self) -> usize {
        self.map.capacity()
    }
    pub fn get<Q: Eq + Hash + ?Sized>(&self, value: &Q) -> Option<&T>
    where
        T: Eq + Hash + core::borrow::Borrow<Q>,
    {
        self.map.get_key_value(value).map(|(k, _)| k)
    }
    pub fn contains<Q: Eq + Hash + ?Sized>(&self, value: &Q) -> bool
    where
        T: core::borrow::Borrow<Q>,
    {
        self.map.contains_key(value)
    }
    pub fn remove<Q: Eq + Hash + ?Sized>(&mut self, value: &Q) -> bool
    where
        T: core::borrow::Borrow<Q>,
    {
        self.map.remove(value).is_some()
    }
    pub fn take<Q: Eq + Hash + ?Sized>(&mut self, value: &Q) -> Option<T>
    where
        T: core::borrow::Borrow<Q>,
    {
        self.map.remove_entry(value).map(|(k, _)| k)
    }
}

impl<T, S: Default> Default for HashSet<T, S> {
    fn default() -> Self {
        Self {
            map: HashMap::default(),
        }
    }
}

impl<T: Clone, S: Clone> Clone for HashSet<T, S> {
    fn clone(&self) -> Self {
        Self {
            map: self.map.clone(),
        }
    }
}

impl<T: fmt::Debug, S> fmt::Debug for HashSet<T, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<T: Eq + Hash, S: BuildHasher + Default> FromIterator<T> for HashSet<T, S> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut set = Self::default();
        set.extend(iter);
        set
    }
}

impl<T: Eq + Hash, S: BuildHasher> Extend<T> for HashSet<T, S> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for t in iter {
            let _ = self.insert(t);
        }
    }
}

impl<T, S> IntoIterator for HashSet<T, S> {
    type Item = T;
    type IntoIter = hash_set::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        hash_set::IntoIter {
            inner: self.map.into_iter(),
        }
    }
}

impl<'a, T, S> IntoIterator for &'a HashSet<T, S> {
    type Item = &'a T;
    type IntoIter = hash_set::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Type alias matching `std::collections::hash_map::DefaultHasher` usage.
pub type DefaultBuildHasher = BuildHasherDefault<DefaultHasher>;
