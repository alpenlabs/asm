//! Bitcoin Merkle tree operations over plain leaf hashes.
//!
//! These work for any leaves, so they serve both the txid tree and the BIP141 wtxid tree. The
//! caller computes the leaves, including the all-zero coinbase leaf of the wtxid tree.
//!
//! Bitcoin's Merkle tree duplicates the last node when a level has an odd number of nodes.

use std::cmp;

use strata_identifiers::Buf32;

use crate::hash::sha256d;

/// Hashes two 32-byte nodes together (SHA-256d of their concatenation).
#[inline(always)]
fn hash_pair(h1: &Buf32, h2: &Buf32) -> Buf32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(h1.as_ref());
    buf[32..].copy_from_slice(h2.as_ref());
    sha256d(&buf)
}

/// Computes the Merkle root of `leaves`, or `None` if there are none.
///
/// A single leaf is its own root. Equivalent to
/// [`calculate_root`](bitcoin::merkle_tree::calculate_root).
///
/// Different leaf lists can share a root, because repeating the trailing leaves can give the same
/// tree (CVE-2012-2459). A caller that treats the root as a commitment to one list must reject
/// duplicate leaves itself.
pub fn merkle_root(mut leaves: impl ExactSizeIterator<Item = Buf32>) -> Option<Buf32> {
    let alloc_capacity = match leaves.len() {
        0 => return None,
        1 => return leaves.next(),
        n => n.div_ceil(2),
    };

    // We need a local copy to pass to `merkle_root_r`. It's more efficient to do the first loop of
    // processing as we make the copy instead of copying the whole iterator.
    let mut alloc = Vec::with_capacity(alloc_capacity);

    while let Some(hash1) = leaves.next() {
        // If the size is odd, use the last element twice.
        let hash2 = leaves.next().unwrap_or(hash1);
        alloc.push(hash_pair(&hash1, &hash2));
    }

    Some(merkle_root_r(&mut alloc))
}

/// Recursively computes the Merkle root from a list of hashes.
///
/// `hashes` must contain at least one hash.
fn merkle_root_r(hashes: &mut [Buf32]) -> Buf32 {
    if hashes.len() == 1 {
        return hashes[0];
    }

    let parent_count = hash_level(hashes);
    merkle_root_r(&mut hashes[..parent_count])
}

/// Computes the same root as [`merkle_root`], but returns `None` if any two sibling nodes are
/// equal.
///
/// No two leaf lists accepted here share a root through repeated nodes (CVE-2012-2459). A list can
/// only copy another list's root by spelling out the duplicate that Bitcoin adds to an odd-sized
/// level. That puts two equal nodes side by side at some level, though not always at the leaves.
/// Bitcoin Core's `ComputeMerkleRoot` detects the mutation the same way.
///
/// Also returns `None` if `leaves` is empty.
pub(crate) fn merkle_root_distinct_siblings(mut leaves: Vec<Buf32>) -> Option<Buf32> {
    while leaves.len() > 1 {
        // An odd last node is paired with itself, which is normal. `as_chunks` leaves it out.
        if leaves
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == pair[1])
        {
            return None;
        }
        let parent_count = hash_level(&mut leaves);
        leaves.truncate(parent_count);
    }
    leaves.first().copied()
}

/// Overwrites the front of `level` with its parent nodes and returns how many there are.
fn hash_level(level: &mut [Buf32]) -> usize {
    let parent_count = level.len().div_ceil(2);
    for idx in 0..parent_count {
        let left = 2 * idx;
        let right = cmp::min(left + 1, level.len() - 1);
        level[idx] = hash_pair(&level[left], &level[right]);
    }
    parent_count
}

/// Returns the sibling hashes on the path from the leaf at `idx` to the root, leaf level first.
///
/// Returns `None` if `idx` is out of bounds for `leaves`, which includes an empty list. A single
/// leaf has an empty path.
pub fn merkle_path(mut leaves: Vec<Buf32>, idx: u32) -> Option<Vec<Buf32>> {
    let mut idx = idx as usize;
    if idx >= leaves.len() {
        return None;
    }

    let mut path = Vec::with_capacity(merkle_tree_depth(leaves.len()));
    while leaves.len() > 1 {
        // The last node of an odd level is its own sibling.
        let sibling = cmp::min(idx ^ 1, leaves.len() - 1);
        path.push(leaves[sibling]);

        let parent_count = hash_level(&mut leaves);
        leaves.truncate(parent_count);
        idx >>= 1;
    }

    Some(path)
}

/// Computes the root reached by hashing `leaf` with each sibling in `path`, leaf level first.
///
/// `position` is the leaf's index in the tree. It decides which side each sibling is on.
///
/// This only computes a root. To prove inclusion, compare the result with a trusted root, and
/// bind `position` and the path length to the tree's leaf count. Without that bound, an inner
/// node can pass as a leaf (CVE-2017-12842).
/// [`TxidInclusionProof::verify`](crate::TxidInclusionProof::verify) does all of this for txids.
pub fn merkle_root_from_path(
    leaf: Buf32,
    path: impl IntoIterator<Item = Buf32>,
    mut position: u32,
) -> Buf32 {
    let mut cur_hash = leaf;
    for sibling in path {
        cur_hash = if position & 1 == 0 {
            hash_pair(&cur_hash, &sibling)
        } else {
            hash_pair(&sibling, &cur_hash)
        };
        position >>= 1;
    }
    cur_hash
}

/// Returns the depth of a Bitcoin Merkle tree with `leaf_count` leaves, i.e. the number of sibling
/// hashes on the path from any leaf to the root: `ceil(log2(leaf_count))`, and `0` for a single
/// leaf.
pub(crate) fn merkle_tree_depth(leaf_count: usize) -> usize {
    match leaf_count {
        0 | 1 => 0,
        n => (usize::BITS - (n - 1).leading_zeros()) as usize,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bitcoin::{TxMerkleNode, hashes::Hash, merkle_tree};
    use proptest::{collection::vec, prelude::*, sample::Index};

    use super::*;

    fn leaves(count: u8) -> Vec<Buf32> {
        (0..count).map(|i| Buf32::from([i; 32])).collect()
    }

    fn bitcoin_root(leaves: &[Buf32]) -> Buf32 {
        let nodes = leaves.iter().map(|l| TxMerkleNode::from_byte_array(l.0));
        let root = merkle_tree::calculate_root(nodes).expect("leaves are not empty");
        Buf32::from(root.to_byte_array())
    }

    /// Small trees cover every odd-level shape, so each one is checked at every position.
    #[test]
    fn test_root_and_paths_match_bitcoin() {
        for count in 1..=33 {
            let leaves = leaves(count);
            let expected = bitcoin_root(&leaves);
            assert_eq!(merkle_root(leaves.iter().copied()), Some(expected));
            assert_eq!(
                merkle_root_distinct_siblings(leaves.clone()),
                Some(expected)
            );

            for (idx, leaf) in leaves.iter().enumerate() {
                let idx = idx as u32;
                let path = merkle_path(leaves.clone(), idx).expect("valid index");
                assert_eq!(path.len(), merkle_tree_depth(leaves.len()));
                assert_eq!(
                    merkle_root_from_path(*leaf, path, idx),
                    expected,
                    "count={count} idx={idx}"
                );
            }
        }
    }

    proptest! {
        /// Reaches deeper trees than the exhaustive test above.
        #[test]
        fn random_leaves_match_bitcoin(
            leaves in vec(any::<[u8; 32]>().prop_map(Buf32::from), 1..500),
            idx in any::<Index>(),
        ) {
            let expected = bitcoin_root(&leaves);
            prop_assert_eq!(merkle_root(leaves.iter().copied()), Some(expected));

            let idx = idx.index(leaves.len());
            let path = merkle_path(leaves.clone(), idx as u32).expect("valid index");
            prop_assert_eq!(merkle_root_from_path(leaves[idx], path, idx as u32), expected);
        }
    }

    /// CVE-2012-2459: every root belongs to at most one accepted list. Checked over all lists of up
    /// to 8 leaves drawn from 3 values.
    #[test]
    fn test_accepted_lists_have_distinct_roots() {
        let values = leaves(3);
        let mut lists: Vec<Vec<Buf32>> = vec![vec![]];
        let mut accepted = HashMap::new();

        for _ in 0..8 {
            lists = lists
                .iter()
                .flat_map(|list| values.iter().map(|v| [list.as_slice(), &[*v]].concat()))
                .collect();
            for list in &lists {
                if let Some(root) = merkle_root_distinct_siblings(list.clone()) {
                    assert_eq!(root, bitcoin_root(list));
                    if let Some(other) = accepted.insert(root, list.clone()) {
                        panic!("{other:?} and {list:?} share a root");
                    }
                }
            }
        }
    }

    #[test]
    fn test_only_equal_siblings_are_rejected() {
        let pick = |idxs: &[usize]| idxs.iter().map(|i| leaves(6)[*i]).collect::<Vec<_>>();

        // Same root as [0, 1, 2]. The copies are siblings at the leaves.
        assert_eq!(merkle_root_distinct_siblings(pick(&[0, 1, 2, 2])), None);
        // Same root as the first six. The copies are siblings one level up.
        assert_eq!(
            merkle_root_distinct_siblings(pick(&[0, 1, 2, 3, 4, 5, 4, 5])),
            None
        );
        // A repeat that is not a sibling gives a root no other accepted list has.
        assert!(merkle_root_distinct_siblings(pick(&[0, 1, 0, 2])).is_some());
    }

    #[test]
    fn test_empty_and_out_of_range() {
        assert_eq!(merkle_root([].into_iter()), None);
        assert_eq!(merkle_root_distinct_siblings(vec![]), None);
        assert_eq!(merkle_path(vec![], 0), None);
        assert_eq!(merkle_path(leaves(3), 3), None);
        assert_eq!(merkle_path(leaves(3), u32::MAX), None);
    }

    #[test]
    fn test_merkle_tree_depth() {
        // ceil(log2(n)); 0 for a single leaf.
        assert_eq!(merkle_tree_depth(1), 0);
        assert_eq!(merkle_tree_depth(2), 1);
        assert_eq!(merkle_tree_depth(3), 2);
        assert_eq!(merkle_tree_depth(4), 2);
        assert_eq!(merkle_tree_depth(5), 3);
        assert_eq!(merkle_tree_depth(8), 3);
        assert_eq!(merkle_tree_depth(9), 4);
    }
}
