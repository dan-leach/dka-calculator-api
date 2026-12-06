const config = require("../config.json");

/**
 * Checks the patient's weight is not more than 2 standard deviations below the mean
 * for their sex and age (config.weightLimits[sex].lower, one value per month of age).
 * There is no upper check: weights above +3SD for age are accepted, and the
 * calculations use the +3SD weight instead (see calculateVariables). The hard
 * minimum and maximum weights are checked by the validator (config.validation.weight).
 * If the `weightLimitOverride` flag is set, the check is skipped and returns `true`.
 *
 * @param {Object} data - The input data object containing patient information and configuration settings.
 * @param {boolean} data.weightLimitOverride - Flag to bypass the weight limit check.
 * @param {string} data.patientSex - The sex of the patient, used to determine the weight limit.
 * @param {number} data.patientAge - The age of the patient in years.
 * @param {number} data.weight - The weight of the patient.
 * @returns {Object} An object containing the result of the check.
 * @returns {boolean} returns.pass - Indicates if the weight is within the limit.
 * @returns {string} returns.error - Error message if the check fails.
 */
function checkWeightWithinLimit(data) {
  try {
    //skip the check if weightLimitOverride is true
    if (data.weightLimitOverride)
      return {
        pass: true,
      };

    const ageInMonths = (data.patientAge * 12).toFixed(0);

    /**
     * Returns the lower weight limit based on patient sex and age in months.
     * @returns {number} - The lower weight limit.
     */
    const lower = () => config.weightLimits[data.patientSex].lower[ageInMonths];

    const weight = data.weight;
    //check the weight is not below the lower limit
    if (weight < lower().toFixed(2)) {
      throw `If weight limit override is not selected, weight must not be more than 2 standard deviations below the mean for age (lower limit ${lower().toFixed(
        2
      )}kg for ${data.patientSex} patient aged ${Math.floor(
        data.patientAge
      )} years and ${ageInMonths - Math.floor(data.patientAge) * 12} months).`;
    }
    return {
      pass: true,
    };
  } catch (error) {
    return {
      pass: false,
      error: error.toString(),
    };
  }
}

module.exports = { checkWeightWithinLimit };
