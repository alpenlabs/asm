//! Bitcoin Merkle tree operations over plain leaf hashes.
//!
//! These work for any leaves, so they serve both the txid tree and the BIP141 wtxid tree. The
//! caller computes the leaves, including the all-zero coinbase leaf of the wtxid tree.
//!
//! Bitcoin's Merkle tree duplicates the last node when a level has an odd number of nodes.

use std::cmp;

use strata_btc_sha256d::{Digest, Sha256d};
use strata_identifiers::Buf32;

use crate::errors::MerkleRootError;

/// Computes the Merkle root of `leaves`.
///
/// A single leaf is its own root. Equivalent to
/// [`calculate_root`](bitcoin::merkle_tree::calculate_root), except that a tree with two equal
/// sibling nodes is rejected.
///
/// Rejecting equal siblings means that no two accepted leaf lists share a root through repeated
/// nodes (CVE-2012-2459). A list can only copy another list's root by spelling out the duplicate
/// that Bitcoin adds to an odd-sized level. That puts two equal nodes side by side at some level,
/// though not always at the leaves. Bitcoin Core's `ComputeMerkleRoot` detects the mutation the
/// same way.
///
/// The [`bitcoin`] crate does not check for this in 0.32, the version we use. Its later versions
/// do, with the same rule. See [rust-bitcoin#5116].
///
/// [rust-bitcoin#5116]: https://github.com/rust-bitcoin/rust-bitcoin/pull/5116
///
/// # Errors
///
/// Returns [`MerkleRootError::NoLeaves`] if `leaves` is empty, or
/// [`MerkleRootError::EqualSiblings`] if two sibling nodes are equal at any level.
pub fn merkle_root(leaves: Vec<Buf32>) -> Result<Buf32, MerkleRootError> {
    digest_merkle_root(to_digests(leaves)).map(|root| root.to_bytes().into())
}

/// Same as [`merkle_root`], for leaves that are already [`Digest`]s. Skipping the conversion
/// matters in the guest, where a block has thousands of leaves.
pub(crate) fn digest_merkle_root(mut leaves: Vec<Digest>) -> Result<Digest, MerkleRootError> {
    let mut hasher = Sha256d::new();
    while leaves.len() > 1 {
        // An odd last node is paired with itself, which is normal. `as_chunks` leaves it out.
        if leaves
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == pair[1])
        {
            return Err(MerkleRootError::EqualSiblings);
        }
        let parent_count = hash_level(&mut hasher, &mut leaves);
        leaves.truncate(parent_count);
    }
    leaves.first().copied().ok_or(MerkleRootError::NoLeaves)
}

/// Overwrites the front of `level` with its parent nodes and returns how many there are.
fn hash_level(hasher: &mut Sha256d, level: &mut [Digest]) -> usize {
    let parent_count = level.len().div_ceil(2);
    for idx in 0..parent_count {
        let left = 2 * idx;
        let right = cmp::min(left + 1, level.len() - 1);
        level[idx] = hasher.hash_pair(&level[left], &level[right]);
    }
    parent_count
}

fn to_digests(hashes: Vec<Buf32>) -> Vec<Digest> {
    hashes.into_iter().map(|hash| hash.0.into()).collect()
}

/// Returns the sibling hashes on the path from the leaf at `idx` to the root, leaf level first.
///
/// Returns `None` if `idx` is out of bounds for `leaves`, which includes an empty list. A single
/// leaf has an empty path.
pub fn merkle_path(leaves: Vec<Buf32>, idx: u32) -> Option<Vec<Buf32>> {
    let mut idx = idx as usize;
    if idx >= leaves.len() {
        return None;
    }

    let mut hasher = Sha256d::new();
    let mut leaves = to_digests(leaves);
    let mut path = Vec::with_capacity(merkle_tree_depth(leaves.len()));
    while leaves.len() > 1 {
        // The last node of an odd level is its own sibling.
        let sibling = cmp::min(idx ^ 1, leaves.len() - 1);
        path.push(leaves[sibling].to_bytes().into());

        let parent_count = hash_level(&mut hasher, &mut leaves);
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
    let mut hasher = Sha256d::new();
    let mut cur_hash = Digest::from(leaf.0);
    for sibling in path {
        let sibling = sibling.0.into();
        cur_hash = if position & 1 == 0 {
            hasher.hash_pair(&cur_hash, &sibling)
        } else {
            hasher.hash_pair(&sibling, &cur_hash)
        };
        position >>= 1;
    }
    cur_hash.to_bytes().into()
}

/// Computes the root of `leaves` and one proof for all leaves at `positions` together.
///
/// The proof is every node that [`merkle_root_from_shared_proof`] needs and cannot compute, level
/// by level from the leaves up. Separate paths would repeat the nodes they share, and with many
/// positions that costs far more than the whole tree.
///
/// Unlike [`merkle_root`], this does not reject equal siblings, so do not use it to check a body.
///
/// `positions` must be in ascending order, without repeats.
///
/// # Panics
///
/// Panics if `leaves` is empty or a position is out of bounds.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the block encoding uses it in the next commit")
)]
pub(crate) fn shared_merkle_proof(
    mut leaves: Vec<Digest>,
    mut positions: Vec<usize>,
) -> (Digest, Vec<Buf32>) {
    let mut hasher = Sha256d::new();
    let mut proof = Vec::new();
    while leaves.len() > 1 {
        let mut parents = Vec::with_capacity(positions.len());
        let mut level = positions.into_iter().peekable();
        while let Some(idx) = level.next() {
            // The last node of an odd level is its own sibling.
            let sibling = cmp::min(idx ^ 1, leaves.len() - 1);
            if sibling != idx && level.next_if_eq(&sibling).is_none() {
                proof.push(leaves[sibling].to_bytes().into());
            }
            parents.push(idx / 2);
        }
        positions = parents;

        let parent_count = hash_level(&mut hasher, &mut leaves);
        leaves.truncate(parent_count);
    }
    (leaves[0], proof)
}

/// Computes the root reached from `nodes`, which are leaves with their positions, and a proof from
/// [`shared_merkle_proof`].
///
/// Returns `None` if the proof has too few or too many nodes, or if `nodes` is empty.
///
/// `leaf_count` must be the real number of leaves, and `nodes` must be in ascending order, without
/// repeats, and in bounds. The caller has to get all of that from a trusted source. If the result
/// is then the tree's root, each node is the leaf at its position. The walk always goes up the full
/// depth of the tree, so an inner node cannot pass as a leaf (CVE-2017-12842).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the block encoding uses it in the next commit")
)]
pub(crate) fn merkle_root_from_shared_proof(
    leaf_count: usize,
    mut nodes: Vec<(usize, Digest)>,
    proof: &[Buf32],
) -> Option<Digest> {
    let mut hasher = Sha256d::new();
    let mut proof = proof.iter().map(|node| Digest::from(node.0));
    let mut width = leaf_count;
    while width > 1 {
        let mut parents = Vec::with_capacity(nodes.len());
        let mut level = nodes.into_iter().peekable();
        while let Some((idx, node)) = level.next() {
            let parent = if idx % 2 == 1 {
                hasher.hash_pair(&proof.next()?, &node)
            } else if idx + 1 == width {
                hasher.hash_pair(&node, &node)
            } else {
                let right = match level.next_if(|(next, _)| *next == idx + 1) {
                    Some((_, right)) => right,
                    None => proof.next()?,
                };
                hasher.hash_pair(&node, &right)
            };
            parents.push((idx / 2, parent));
        }
        nodes = parents;
        width = width.div_ceil(2);
    }
    let (_, root) = nodes.first()?;
    proof.next().is_none().then_some(*root)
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
            assert_eq!(merkle_root(leaves.clone()), Ok(expected));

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
            prop_assert_eq!(merkle_root(leaves.clone()), Ok(expected));

            let idx = idx.index(leaves.len());
            let path = merkle_path(leaves.clone(), idx as u32).expect("valid index");
            prop_assert_eq!(merkle_root_from_path(leaves[idx], path, idx as u32), expected);
        }
    }

    fn select(leaves: &[Buf32], positions: &[usize]) -> Vec<(usize, Digest)> {
        let node = |idx: &usize| (*idx, leaves[*idx].0.into());
        positions.iter().map(node).collect()
    }

    /// Covers every set of positions in every tree of up to 9 leaves.
    #[test]
    fn test_shared_proofs_reach_the_root() {
        for count in 1..=9u8 {
            let leaves = leaves(count);
            let expected = bitcoin_root(&leaves);
            for set in 1..1u32 << count {
                let positions: Vec<_> = (0..count.into()).filter(|i| set >> i & 1 == 1).collect();
                let (root, proof) =
                    shared_merkle_proof(to_digests(leaves.clone()), positions.clone());
                assert_eq!(root.to_bytes(), expected.0);

                let nodes = select(&leaves, &positions);
                let reached = |nodes, proof: &[Buf32]| {
                    merkle_root_from_shared_proof(leaves.len(), nodes, proof)
                };
                assert_eq!(reached(nodes.clone(), &proof), Some(root));

                let mut longer = proof.clone();
                longer.push(Buf32::zero());
                assert_eq!(reached(nodes.clone(), &longer), None);
                if let Some((_, shorter)) = proof.split_last() {
                    assert_eq!(reached(nodes.clone(), shorter), None);
                }
                for i in 0..nodes.len() {
                    let mut forged = nodes.clone();
                    forged[i].1 = [0xff; 32].into();
                    assert_ne!(reached(forged, &proof), Some(root));
                }
            }
        }
    }

    proptest! {
        /// A block can have thousands of positions to prove. Together they must never cost more
        /// than the rest of the tree.
        #[test]
        fn shared_proof_is_never_larger_than_the_other_leaves(
            leaves in vec(any::<[u8; 32]>().prop_map(Buf32::from), 1..500),
            picked in vec(any::<bool>(), 500),
        ) {
            let positions: Vec<_> = (0..leaves.len()).filter(|i| picked[*i]).collect();
            prop_assume!(!positions.is_empty());
            let (root, proof) = shared_merkle_proof(to_digests(leaves.clone()), positions.clone());
            prop_assert_eq!(root.to_bytes(), bitcoin_root(&leaves).0);
            prop_assert!(proof.len() <= leaves.len() - positions.len());
            let nodes = select(&leaves, &positions);
            prop_assert_eq!(
                merkle_root_from_shared_proof(leaves.len(), nodes, &proof),
                Some(root)
            );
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
                if let Ok(root) = merkle_root(list.clone()) {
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
        assert_eq!(
            merkle_root(pick(&[0, 1, 2, 2])),
            Err(MerkleRootError::EqualSiblings)
        );
        // Same root as the first six. The copies are siblings one level up.
        assert_eq!(
            merkle_root(pick(&[0, 1, 2, 3, 4, 5, 4, 5])),
            Err(MerkleRootError::EqualSiblings)
        );
        // A repeat that is not a sibling gives a root no other accepted list has.
        assert!(merkle_root(pick(&[0, 1, 0, 2])).is_ok());
    }

    #[test]
    fn test_empty_and_out_of_range() {
        assert_eq!(merkle_root(vec![]), Err(MerkleRootError::NoLeaves));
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
