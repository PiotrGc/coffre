//! Le contenu du coffre : la liste des secrets, encodée en octets avant le chiffrement (décision D4).
//! Utilisé par : plus tard `crypto.rs`, qui chiffre ces octets et les relit après déchiffrement.
//! Ne chiffre rien et ne touche à aucun fichier : il transforme une liste en octets, et l'inverse.
//!
//! Format, répété pour chaque secret, dans l'ordre alphabétique strict des noms :
//!   longueur du nom (1 octet) | nom (ASCII) | longueur de la valeur (u32 petit-boutiste) | valeur
//! Un contenu vide (aucun secret) fait 0 octet.

use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::erreur::Erreur;
use crate::nom;
use crate::secret::Secret;

/// La liste des secrets, triée par nom. `BTreeMap` garde ses clés triées : l'encodage sort toujours dans
/// le même ordre, et le décodage peut exiger cet ordre (un seul encodage possible pour une même liste).
pub type Entrees = BTreeMap<String, Secret>;

/// Taille maximale d'une valeur : 64 KiB. Un mot de passe en fait quelques dizaines ; la borne sert à
/// refuser un fichier abîmé qui annoncerait une valeur de 4 Gio.
pub const VALEUR_MAX: usize = 64 * 1024;

/// Encode la liste en octets, prêts à chiffrer.
///
/// Rend un `Zeroizing<Vec<u8>>` : le tampon s'efface tout seul quand il est libéré, puisqu'il contient
/// tous les secrets en clair. Il est réservé d'un coup à sa taille finale (`with_capacity`), pour qu'il ne
/// se réalloue jamais en laissant une copie derrière lui.
///
/// Erreurs : un nom invalide (`NomInvalide`), une valeur vide ou de plus de 64 KiB (`ContenuAbime`).
/// On vérifie à l'écriture ce qu'on exigera à la lecture : un coffre écrit est toujours relisible.
pub fn encoder(entrees: &Entrees) -> Result<Zeroizing<Vec<u8>>, Erreur> {
    // Premier passage : tout vérifier et calculer la taille exacte, avant d'écrire le moindre octet en clair.
    let mut taille = 0;
    for (nom, valeur) in entrees {
        nom::valider(nom)?;
        verifier_longueur_valeur(valeur.len())?;
        taille += 1 + nom.len() + 4 + valeur.len();
    }
    // Second passage : écrire dans un tampon déjà à la bonne taille (aucune réallocation possible).
    let mut octets = Zeroizing::new(Vec::with_capacity(taille));
    for (nom, valeur) in entrees {
        // Les deux conversions ne peuvent pas tronquer : nom ≤ 64 et valeur ≤ 64 KiB, vérifiés plus haut.
        octets.push(nom.len() as u8);
        octets.extend_from_slice(nom.as_bytes());
        octets.extend_from_slice(&(valeur.len() as u32).to_le_bytes());
        octets.extend_from_slice(valeur.exposer());
    }
    Ok(octets)
}

/// Une valeur fait de 1 octet à `VALEUR_MAX` octets.
fn verifier_longueur_valeur(longueur: usize) -> Result<(), Erreur> {
    if longueur == 0 {
        return Err(Erreur::ContenuAbime("valeur vide"));
    }
    if longueur > VALEUR_MAX {
        return Err(Erreur::ContenuAbime("valeur de plus de 64 KiB"));
    }
    Ok(())
}

/// Retire les `n` premiers octets de `reste` et les rend ; erreur s'il en reste moins de `n`.
///
/// Durée de vie `'a` : la tranche rendue pointe dans les mêmes octets que `reste` (aucune copie). Rust
/// vérifie ainsi qu'on ne l'utilise pas après la libération du tampon d'origine.
/// `split_at_checked` rend `None` au lieu de paniquer quand `n` dépasse la longueur.
fn prendre<'a>(reste: &mut &'a [u8], n: usize) -> Result<&'a [u8], Erreur> {
    let (debut, suite) = reste
        .split_at_checked(n)
        .ok_or(Erreur::ContenuAbime("contenu tronqué"))?;
    *reste = suite;
    Ok(debut)
}

/// Décode des octets (le contenu déchiffré) en liste de secrets.
///
/// Les octets viennent d'un fichier : ils ne sont pas fiables. Chaque longueur est vérifiée avant d'être
/// utilisée, et toute anomalie rend une erreur, jamais une panique.
/// Erreurs : `NomInvalide`, ou `ContenuAbime` (tronqué, valeur vide ou trop grande, noms pas dans l'ordre
/// ou en double).
pub fn decoder(octets: &[u8]) -> Result<Entrees, Erreur> {
    let mut entrees = Entrees::new();
    // `reste` avance à chaque lecture : la boucle s'arrête quand tout a été consommé.
    let mut reste = octets;
    while !reste.is_empty() {
        let longueur_nom = prendre(&mut reste, 1)?[0] as usize;
        let nom_octets = prendre(&mut reste, longueur_nom)?;
        // Un nom qui n'est pas de l'UTF-8 est forcément invalide (la règle n'admet que de l'ASCII).
        let nom = std::str::from_utf8(nom_octets).map_err(|_| Erreur::NomInvalide)?;
        nom::valider(nom)?; // la même règle qu'à l'écriture

        // Ordre strict : chaque nom doit venir après le précédent. Cela refuse aussi les doublons.
        // `if let … && …` (« let chain », édition 2024) : la condition ne s'évalue que s'il y a un précédent.
        if let Some((precedent, _)) = entrees.last_key_value()
            && nom <= precedent.as_str()
        {
            return Err(Erreur::ContenuAbime("noms en double ou dans le désordre"));
        }

        let longueur_octets = prendre(&mut reste, 4)?;
        let longueur_valeur = u32::from_le_bytes([
            longueur_octets[0],
            longueur_octets[1],
            longueur_octets[2],
            longueur_octets[3],
        ]) as usize;
        // La borne est vérifiée AVANT de lire la valeur : une longueur de 4 Gio annoncée s'arrête ici.
        verifier_longueur_valeur(longueur_valeur)?;
        let valeur = prendre(&mut reste, longueur_valeur)?;

        entrees.insert(nom.to_string(), Secret::copier(valeur));
    }
    Ok(entrees)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Construit une liste à partir de couples (nom, valeur) fictifs.
    fn liste(couples: &[(&str, &[u8])]) -> Entrees {
        couples
            .iter()
            .map(|(n, v)| (n.to_string(), Secret::copier(v)))
            .collect()
    }

    /// Vérifie que deux listes ont les mêmes noms et les mêmes valeurs (`Secret` n'a pas `PartialEq`).
    fn identiques(a: &Entrees, b: &Entrees) {
        assert_eq!(a.len(), b.len());
        for ((na, va), (nb, vb)) in a.iter().zip(b.iter()) {
            assert_eq!(na, nb);
            assert_eq!(va.exposer(), vb.exposer(), "valeur de {na}");
        }
    }

    /// Encode une entrée à la main, sans passer par `encoder` : pour fabriquer des contenus abîmés.
    fn entree_brute(nom: &[u8], longueur_annoncee: u32, valeur: &[u8]) -> Vec<u8> {
        let mut o = vec![nom.len() as u8];
        o.extend_from_slice(nom);
        o.extend_from_slice(&longueur_annoncee.to_le_bytes());
        o.extend_from_slice(valeur);
        o
    }

    #[test]
    fn aller_retour() {
        let grande = vec![0xAB; VALEUR_MAX];
        for cas in [
            liste(&[]),
            liste(&[("a", b"x")]),
            liste(&[("zz", b"2"), ("a_1", b"un"), ("m", b"\0\xff")]),
            liste(&[("grande", &grande)]),
        ] {
            let octets = encoder(&cas).unwrap();
            identiques(&decoder(&octets).unwrap(), &cas);
        }
    }

    #[test]
    fn encodage_exact_d_une_entree() {
        let octets = encoder(&liste(&[("ab", b"xyz")])).unwrap();
        assert_eq!(
            octets.as_slice(),
            &[2, b'a', b'b', 3, 0, 0, 0, b'x', b'y', b'z']
        );
    }

    #[test]
    fn contenu_vide_fait_zero_octet() {
        assert!(encoder(&liste(&[])).unwrap().is_empty());
        assert!(decoder(&[]).unwrap().is_empty());
    }

    #[test]
    fn refuse_un_contenu_tronque_a_chaque_longueur() {
        let octets = encoder(&liste(&[("nom", b"valeur")])).unwrap();
        // Une seule entrée : toute coupure (sauf 0 octet, qui est un coffre vide) tombe au milieu.
        for n in 1..octets.len() {
            assert!(
                matches!(decoder(&octets[..n]), Err(Erreur::ContenuAbime(_))),
                "coupé à {n} octets"
            );
        }
    }

    #[test]
    fn refuse_les_noms_invalides() {
        for nom in [&b""[..], b"A", b"../x", b"\xff"] {
            let octets = entree_brute(nom, 1, b"v");
            assert_eq!(decoder(&octets).err(), Some(Erreur::NomInvalide), "{nom:?}");
        }
    }

    #[test]
    fn refuse_les_noms_en_double_ou_dans_le_desordre() {
        let mut double = entree_brute(b"a", 1, b"1");
        double.extend(entree_brute(b"a", 1, b"2"));
        let mut desordre = entree_brute(b"b", 1, b"1");
        desordre.extend(entree_brute(b"a", 1, b"2"));
        for octets in [double, desordre] {
            assert!(matches!(decoder(&octets), Err(Erreur::ContenuAbime(_))));
        }
    }

    #[test]
    fn refuse_une_valeur_vide_ou_trop_grande() {
        let vide = entree_brute(b"a", 0, b"");
        let trop = vec![0u8; VALEUR_MAX + 1];
        let trop_grande = entree_brute(b"a", (VALEUR_MAX + 1) as u32, &trop);
        // Une longueur énorme annoncée, sans les octets derrière : refusée sans essayer de les lire.
        let enorme = entree_brute(b"a", u32::MAX, b"x");
        for octets in [vide, trop_grande, enorme] {
            assert!(matches!(decoder(&octets), Err(Erreur::ContenuAbime(_))));
        }
    }

    #[test]
    fn encoder_refuse_ce_que_decoder_refuserait() {
        let trop = vec![1u8; VALEUR_MAX + 1];
        assert_eq!(
            encoder(&liste(&[("Majuscule", b"v")])).err(),
            Some(Erreur::NomInvalide)
        );
        assert!(matches!(
            encoder(&liste(&[("a", b"")])),
            Err(Erreur::ContenuAbime(_))
        ));
        assert!(matches!(
            encoder(&liste(&[("a", &trop)])),
            Err(Erreur::ContenuAbime(_))
        ));
    }
}
