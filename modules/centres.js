/**
 * Treating centre names and their aliases.
 *
 * Episodes store the centre name as it was in config.regions when the episode
 * was created. When a centre is renamed, its previous names are kept in
 * config.centreAliases (current name -> array of previous names), so that
 * episodes stored under a previous name still match the current name.
 *
 * Centre names are stored after express-validator's .escape() (e.g. an
 * apostrophe is stored as &#x27;), so both the raw and escaped forms of every
 * name are matched.
 */
const config = require("../config.json");

/**
 * Same HTML escaping as express-validator's .escape() (validator.js escape),
 * applied to centre names before they are stored.
 * @param {string} str
 * @returns {string}
 */
const escapeLikeValidator = (str) =>
  str
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\//g, "&#x2F;")
    .replace(/\\/g, "&#x5C;")
    .replace(/`/g, "&#96;");

/**
 * Returns the previous names (aliases) of a current centre name.
 * @param {string} centre - Current centre name, raw or escaped.
 * @returns {string[]} - Previous names (raw), or an empty array.
 */
function aliasesOf(centre) {
  const aliases = config.centreAliases || {};
  const key = Object.keys(aliases).find(
    (name) => name === centre || escapeLikeValidator(name) === centre
  );
  return key ? aliases[key] : [];
}

/**
 * Returns every name an episode for this centre may be stored under: the name
 * itself and its aliases, each in raw and escaped form, without duplicates.
 * @param {string} centre - Centre name, raw or escaped.
 * @returns {string[]}
 */
function centreNamesFor(centre) {
  const names = [centre, ...aliasesOf(centre)];
  return [...new Set(names.flatMap((name) => [name, escapeLikeValidator(name)]))];
}

/**
 * Whether a stored centre name matches a submitted (current) centre name,
 * directly or through one of the submitted centre's aliases.
 * @param {string} storedCentre - Centre name stored with the episode.
 * @param {string} submittedCentre - Centre name submitted now.
 * @returns {boolean}
 */
function centreMatches(storedCentre, submittedCentre) {
  return centreNamesFor(submittedCentre).includes(storedCentre);
}

module.exports = { centreNamesFor, centreMatches, escapeLikeValidator };
