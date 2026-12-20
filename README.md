<div align="center">

<img src="docs/icon.svg" alt="" width="96">

# Spring Security Endpoint Map

**Toutes les adresses de ton API Spring sur une carte, et qui peut les appeler. Celles ouvertes à tous sont en rouge.**

[Installation](#installation) · [Utilisation](#utilisation) · [Règles](#règles) · [Limites](#limites)

[![build](https://github.com/mazy06/spring-security-endpoint-map/actions/workflows/build.yml/badge.svg)](https://github.com/mazy06/spring-security-endpoint-map/actions/workflows/build.yml)
[![version](https://img.shields.io/github/v/release/mazy06/spring-security-endpoint-map?label=version)](https://github.com/mazy06/spring-security-endpoint-map/releases/latest)
![Java 17+](https://img.shields.io/badge/Java-17%2B-orange)
![Spring Security](https://img.shields.io/badge/Spring%20Security-6DB33F?logo=springsecurity&logoColor=white)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-lightgrey)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/apercu-sombre.png">
  <img src="docs/apercu-clair.png" alt="Carte des accès : chaque carré est une adresse, rouge si elle est ouverte à tous" width="850">
</picture>

[Application de bureau](https://github.com/mazy06/spring-security-endpoint-map/releases/tag/desktop-1.1.0) · [Code signing policy](CODE_SIGNING.md)

</div>

## Pourquoi

Les droits d'une API Spring sont répartis entre la configuration et les annotations des contrôleurs. Une règle trop large placée en premier, une faute dans une adresse, ou une annotation jamais activée, et une route se retrouve ouverte sans que rien ne le signale.

L'outil lit ton code source, rejoue les règles dans l'ordre de Spring Security, et donne pour chaque adresse la réponse finale : qui passe, et quelle ligne l'a décidé. Il ne lance pas l'application.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/regles-sombre.png">
  <img src="docs/regles-clair.png" alt="Les règles dans l'ordre, avec le nombre d'adresses que chacune décide" width="850">
</picture>

## Installation

Il faut Java 17 ou plus. Télécharge `spring-security-endpoint-map.jar` depuis la [dernière version](https://github.com/mazy06/spring-security-endpoint-map/releases/latest), ou en ligne de commande :

```bash
curl -LO https://github.com/mazy06/spring-security-endpoint-map/releases/latest/download/spring-security-endpoint-map.jar
```

Ce fichier fonctionne seul, sur macOS, Windows et Linux.

## Utilisation

```bash
java -jar spring-security-endpoint-map.jar ~/mon-projet --format html --output rapport.html
```

Ouvre ensuite `rapport.html`. Pour essayer tout de suite, le dossier `examples` de ce dépôt contient une boutique volontairement mal protégée.

| Option | Effet |
|---|---|
| `--format F` | `text` (par défaut), `html`, `json`, `csv` ou `github` |
| `--output FICHIER` | Écrit le rapport dans un fichier |
| `--since REF` | N'affiche que les fichiers modifiés depuis une branche ou un commit Git |
| `--fail-on N` | Code de sortie 1 à partir de `high` (par défaut), `medium`, `low`, ou `never` |
| `--ignore REGLES` | Règles à ignorer, séparées par des virgules |

Le format `csv` donne la liste de toutes les adresses et de leurs accès, à ouvrir dans un tableur pour un audit.

### Dans GitHub Actions

Avec `--format github`, les problèmes apparaissent directement sur les lignes de la pull request.

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- run: curl -sSLO https://github.com/mazy06/spring-security-endpoint-map/releases/latest/download/spring-security-endpoint-map.jar
- run: java -jar spring-security-endpoint-map.jar . --since origin/main --format github
```

### Ignorer une règle

Ajoute un commentaire dans la méthode, ou juste au-dessus de la règle :

```java
// endpoint-ignore SE001 : formulaire public, limité à 5 envois par minute
@PostMapping("/estimate")
public Estimate estimate(@RequestBody Request request) { … }
```

## Ce qui est lu

- Les contrôleurs, leurs interfaces et leurs classes parentes, avec les constantes et les valeurs de `application.yml`.
- Les `SecurityFilterChain`, leur ordre et leur `securityMatcher`, l'ancienne forme `configure(HttpSecurity)` et `WebSecurityCustomizer`.
- `@PreAuthorize`, `@Secured`, `@RolesAllowed` et `@DenyAll`, y compris dans tes propres annotations.

## Règles

| Règle | Niveau | Problème |
|---|---|---|
| SE001 | Faible à élevé | Écriture ou administration ouverte à tous |
| SE002 | Faible | Webhook ouvert, dont la signature est à vérifier |
| SE003 | Faible ou moyen | Lecture ouverte sur des données peut-être privées |
| SE004 | Moyen | Administration accessible à tout utilisateur connecté |
| SE005 | Faible ou moyen | Oubli possible : les adresses voisines exigent un droit |
| SE006 | Élevé | Annotation de sécurité jamais activée |
| SE007 | Moyen | Adresse refusée à tout le monde, faute de règle |
| SE008 | Moyen ou élevé | Règle jamais atteinte, car une autre plus large la précède |
| SE009 | Faible ou moyen | Règle qui ne correspond à aucune adresse |
| SE010 | Moyen | `hasRole` et `hasAuthority` confondus |
| SE011 | Élevé | Protection CSRF désactivée avec une session |
| SE012 | Élevé | CORS ouvert à tous les sites, avec les cookies |

## Limites

- L'outil ne remplace pas un test d'intrusion. Il ne vérifie pas qu'un utilisateur ne voit que ses propres données.
- Les contrôles faits dans le code (`if (!user.isAdmin())`) ou par un filtre maison ne sont pas vus : une adresse en rouge peut être protégée autrement.
- Un filtre dont la portée est calculée pour chaque requête est ignoré, et le rapport le signale.
- Si un filtre est réservé à un profil de développement ou de test, il est ignoré aussi.
- Les adresses d'Actuator, de Spring Data REST et des routes fonctionnelles (`RouterFunction`) ne sont pas listées.
- Seul le code Java est lu, pas Kotlin.

## Développement

```bash
mvn package
```

Le résultat est `target/spring-security-endpoint-map.jar`.

## Licence

[MIT](LICENSE)
