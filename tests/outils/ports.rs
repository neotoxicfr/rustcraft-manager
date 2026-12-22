//! Ports libres pour les tests, choisis sous les plages que Linux (32768 et plus) et Windows (49152 et
//! plus) donnent aux connexions sortantes : un port demandé au système puis relâché peut être repris
//! par la connexion d'un test voisin avant que le serveur testé ne l'ouvre. Au-dessus aussi de 25565
//! (jeu) et des ports RCON que le gestionnaire choisit lui-même.

use std::net::TcpListener;
use std::sync::atomic::{AtomicU32, Ordering};

/// Un port jamais rendu deux fois par ce processus ; chaque processus commence dans son propre bloc.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let base = std::process::id() % 150 * 40;
    for _ in 0..6_000 {
        let port = (26_000 + (base + NEXT.fetch_add(1, Ordering::Relaxed)) % 6_000) as u16;
        if TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return port;
        }
    }
    panic!("aucun port libre entre 26000 et 31999");
}
