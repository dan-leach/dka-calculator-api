const config = require("../config.json");

/**
 * Returns the +3SD weight for age and sex from config.weightLimits3SD.
 * Uses the table row at or below the patient's age (rows are every half year);
 * ages of 18 years and over use the 18-year row (the last row).
 * @param {string} sex - "male" or "female".
 * @param {number} age - Patient age in years (decimal, unrounded).
 * @returns {{ rowAge: number, kg: number }} - The table row used.
 */
const lookupWeightLimit3SD = (sex, age) => {
  const rows = config.weightLimits3SD[sex];
  if (!rows) throw new Error(`No +3SD weight table for sex [${sex}].`);
  let row;
  for (const candidate of rows) {
    if (candidate[0] <= age) row = candidate;
  }
  if (!row)
    throw new Error(`No +3SD weight table row found for age [${age}] years.`);
  return { rowAge: row[0], kg: row[1] };
};

/**
 * Performs the 2026 BSPED guideline calculations based on patient data.
 * Every weight-based value uses the weight used: the lower of the actual weight
 * and the +3SD weight for age and sex. Numbers are returned unrounded; the
 * formula, limit and working strings are HTML for display.
 * @param {Object} data - Patient data including weight, age, sex, pH, etc.
 * @returns {Object} - An object containing calculated values and any errors encountered.
 */
const calculateVariables = (data) => {
  const errors = [];

  // Formats a weight for working strings.
  const kg = (w) => `${w.toFixed(2)}kg`;

  /**
   * Utility function: converts a volume into a rate per unit time.
   * @param {number} volume - The total volume.
   * @param {number} unitTime - The time period over which the volume is administered.
   * @returns {number} - The rate of volume per unit time.
   */
  const volumeToRate = (volume, unitTime) => volume / unitTime;

  /**
   * Determines the weight used for all weight-based calculations:
   * the lower of the actual weight and the +3SD weight for age and sex.
   * @returns {Object} - actual, used, limit (HTML), isCapped, formula and working.
   */
  const calculateWeight = () => {
    const actual = data.weight;
    const { rowAge, kg: limitKg } = lookupWeightLimit3SD(
      data.patientSex,
      data.patientAge
    );
    const isCapped = actual > limitKg;
    const used = isCapped ? limitKg : actual;

    const lastRowAge =
      config.weightLimits3SD[data.patientSex][
        config.weightLimits3SD[data.patientSex].length - 1
      ][0];
    const ageBand =
      rowAge >= lastRowAge
        ? `${rowAge} years and over`
        : `${rowAge} to under ${rowAge + 0.5} years`;

    const formula =
      "Lower of [Actual weight (kg)] and [+3SD weight for age and sex (kg)]";
    const limit = `${kg(limitKg)} (+3SD weight for ${data.patientSex} patient aged ${ageBand})`;
    const working = isCapped
      ? `Actual weight [${kg(actual)}] exceeds the +3SD weight for age [${kg(
          limitKg
        )}] ==> ${kg(used)}`
      : `Actual weight [${kg(actual)}] does not exceed the +3SD weight for age [${kg(
          limitKg
        )}] ==> ${kg(used)}`;

    return {
      actual,
      used,
      limit,
      isCapped,
      formula,
      working,
    };
  };
  const weight = calculateWeight();
  const w = weight.used;

  /**
   * Determines the severity of the condition based on pH and bicarbonate levels.
   * @returns {string|boolean} - Severity level ("severe", "moderate", "mild") or false if no valid severity is found.
   */
  const calculateSeverity = () => {
    /**
     * Gets the severity based on pH and bicarbonate.
     * @returns {string} - The severity grade if matched, otherwise false.
     */
    const calculateVal = () => {
      /**
       * Checks if the given pH and bicarbonate values fall within the range for a specific severity level.
       * @param {Object} levelConfig - Configuration for the severity level.
       * @returns {string|false} - Severity level if matched, otherwise false.
       */
      const checkSeverityLevel = (levelConfig) => {
        const { pHRange, bicarbonateBelow } = levelConfig;

        if (
          (data.pH < pHRange.upper && data.pH >= pHRange.lower) ||
          //only a numeric bicarbonate counts: null would otherwise coerce to 0 and match every level
          (typeof data.bicarbonate === "number" &&
            data.bicarbonate < bicarbonateBelow)
        ) {
          return levelConfig.severity;
        }

        return false;
      };

      // Severity levels configuration
      const severityLevels = [
        { severity: "severe", ...config.severity.severe },
        { severity: "moderate", ...config.severity.moderate },
        { severity: "mild", ...config.severity.mild },
      ];

      // Check each severity level
      for (const levelConfig of severityLevels) {
        const result = checkSeverityLevel(levelConfig);
        if (result) {
          return result;
        }
      }

      // Log error if no valid severity is found
      throw new Error(
        `pH of ${data.pH} and bicarbonate of ${data.bicarbonate} mmol/L does not meet the diagnostic threshold for DKA.`
      );
    };
    const val = calculateVal();

    const formula = `pH [>=${config.severity.mild.pHRange.lower} and <${config.severity.mild.pHRange.upper}] or bicarbonate [<${config.severity.mild.bicarbonateBelow}mmol/L] ==> mild<br>pH [>=${config.severity.moderate.pHRange.lower} and <${config.severity.moderate.pHRange.upper}] or bicarbonate [<${config.severity.moderate.bicarbonateBelow}mmol/L] ==> moderate<br>pH [>=${config.severity.severe.pHRange.lower} and <${config.severity.severe.pHRange.upper}] or bicarbonate [<${config.severity.severe.bicarbonateBelow}mmol/L] ==> severe<br>(if bicarbonate and pH return different severity levels, most severe option is used)`;

    /**
     * Generates a string showing the working used to find the severity level.
     * @returns {string} - The generated string.
     */
    const working = () => {
      if (!val) return false;
      //state only the criteria that met the selected severity level (same tests as checkSeverityLevel),
      //so the working never claims a value is in a range it is not
      const { pHRange, bicarbonateBelow } = config.severity[val];
      const criteriaMet = [];
      if (data.pH < pHRange.upper && data.pH >= pHRange.lower)
        criteriaMet.push(
          `pH [${data.pH}] is [>=${pHRange.lower} and <${pHRange.upper}]`
        );
      if (
        typeof data.bicarbonate === "number" &&
        data.bicarbonate < bicarbonateBelow
      )
        criteriaMet.push(
          `bicarbonate [${data.bicarbonate}] is [<${bicarbonateBelow}mmol/L]`
        );
      return `${criteriaMet.join(" and ")} ==> ${val}`;
    };

    return {
      val,
      formula,
      working: working(),
    };
  };
  const severity = calculateSeverity();

  /**
   * Calculates a weight-based volume with a maximum (shock bolus, initial fluids).
   * @param {number} mlsPerKg - Volume per kg of weight used.
   * @param {number} cap - Maximum volume in mL.
   * @returns {Object} - val, mlsPerKg, cap, isCapped, formula, limit and working.
   */
  const calculateCappedVolume = (mlsPerKg, cap) => {
    const uncapped = w * mlsPerKg;
    const isCapped = uncapped > cap;
    const val = isCapped ? cap : uncapped;

    const formula = `[${mlsPerKg}mL/kg] x [Weight used (kg)]`;
    const limit = `${cap}mL`;
    const working = isCapped
      ? `[${mlsPerKg}mL/kg] x [${kg(w)}] = <s>${uncapped.toFixed(
          0
        )}mL</s> (exceeds limit) ==> ${cap}mL`
      : `[${mlsPerKg}mL/kg] x [${kg(w)}] = ${uncapped.toFixed(0)}mL`;

    return {
      val,
      mlsPerKg,
      cap,
      isCapped,
      formula,
      limit,
      working,
    };
  };

  // Shock bolus: given only if shocked (the pathway decides); never subtracted from the deficit.
  const shockBolusVolume = calculateCappedVolume(
    config.mlsPerKg.shockBolus,
    config.maxVolumes.shockBolus
  );

  // Initial fluids: subtracted from the deficit unless shocked.
  const initialFluidsVolume = calculateCappedVolume(
    config.mlsPerKg.initialFluids,
    config.maxVolumes.initialFluids
  );

  /**
   * Calculates the fluid deficit based on the severity of the condition and the weight used.
   * @returns {Object} - An object containing deficit percentage, volume, volume less initial fluids and rate.
   */
  const calculateDeficit = () => {
    /**
     * Determines the deficit percentage based on severity.
     * @returns {Object} - An object containing the deficit percentage, formula, and working calculation.
     */
    const calculatePercentage = () => {
      const severityMap = {
        severe: config.severity.severe.deficitPercentage,
        moderate: config.severity.moderate.deficitPercentage,
        mild: config.severity.mild.deficitPercentage,
      };
      if (!severityMap.hasOwnProperty(severity.val)) {
        throw new Error(
          `Unable to select deficit percentage using severity rating [${severity.val}]`
        );
      }
      const val = severityMap[severity.val];

      return {
        val,
        formula: `Severity [mild] ==> ${config.severity.mild.deficitPercentage}%<br>Severity [moderate] ==> ${config.severity.moderate.deficitPercentage}%<br>Severity [severe] ==> ${config.severity.severe.deficitPercentage}%`,
        working: `Severity [${severity.val}] ==> ${val}%`,
      };
    };
    const percentage = calculatePercentage();

    /**
     * Calculates the deficit volume (no maximum).
     * @returns {Object} - An object containing deficit volume, formula and working calculation.
     */
    const calculateVolume = () => {
      const val = percentage.val * w * 10;
      return {
        val,
        formula: "[Deficit percentage] x [Weight used (kg)] x 10",
        working: `[${percentage.val}%] x [${kg(w)}] x 10 = ${val.toFixed(
          0
        )}mL`,
      };
    };
    const volume = calculateVolume();

    /**
     * Calculates the deficit volume less the initial fluids volume (not subtracted if shocked).
     * @returns {Object} - An object containing the volume, initial fluids subtracted, formula and working.
     */
    const calculateVolumeLessInitialFluids = () => {
      const initialFluidsToSubtract = data.shockPresent
        ? 0
        : initialFluidsVolume.val;
      const val = volume.val - initialFluidsToSubtract;

      return {
        val,
        initialFluidsToSubtract,
        formula:
          "[Deficit volume] - [Initial fluids volume (not subtracted if shocked)]",
        working: `[${volume.val.toFixed(
          0
        )}mL] - [${initialFluidsToSubtract.toFixed(0)}mL${
          data.shockPresent ? " (shocked)" : ""
        }] = ${val.toFixed(0)}mL`,
      };
    };
    const volumeLessInitialFluids = calculateVolumeLessInitialFluids();

    /**
     * Calculates the rate at which the fluid deficit should be replaced.
     * @returns {Object} - An object containing the rate, formula, and working calculation.
     */
    const calculateRate = () => {
      const replacementDuration = config.deficitReplacementDuration;
      const val = volumeToRate(volumeLessInitialFluids.val, replacementDuration);

      return {
        val,
        formula:
          "[Deficit volume less initial fluids] ÷ [deficit replacement duration in hours]",
        working: `[${volumeLessInitialFluids.val.toFixed(
          0
        )}mL] ÷ [${replacementDuration} hours] = ${val.toFixed(1)}mL/hour`,
      };
    };

    return {
      percentage,
      volume,
      volumeLessInitialFluids,
      rate: calculateRate(),
    };
  };
  const deficit = calculateDeficit();

  /**
   * Calculates the daily maintenance fluid volume (Holliday–Segar, no maximum) and rate.
   * @returns {Object} - An object containing maintenance volume and rate.
   */
  const calculateMaintenance = () => {
    const calculateVolume = () => {
      let val, formula, calculation;
      if (w < 10) {
        val = w * 100;
        formula = "[Weight used (kg)] x 100";
        calculation = `[${kg(w)}] x 100`;
      } else if (w < 20) {
        val = (w - 10) * 50 + 1000;
        formula = "1000 + [(Weight used (kg) - 10) x 50]";
        calculation = `1000 + [(${kg(w)} - 10) x 50]`;
      } else {
        val = (w - 20) * 20 + 1500;
        formula = "1500 + [(Weight used (kg) - 20) x 20]";
        calculation = `1500 + [(${kg(w)} - 20) x 20]`;
      }
      return {
        val,
        formula,
        working: `${calculation} = ${val.toFixed(0)}mL`,
      };
    };
    const volume = calculateVolume();

    const calculateRate = () => {
      const val = volume.val / 24;
      return {
        val,
        formula: "[Daily maintenance volume] ÷ 24 hours",
        working: `[${volume.val.toFixed(0)}mL] ÷ 24 hours = ${val.toFixed(
          1
        )}mL/hour`,
      };
    };

    return {
      volume,
      rate: calculateRate(),
    };
  };
  const maintenance = calculateMaintenance();

  /**
   * Calculates the starting fluid rate by summing deficit and maintenance rates.
   * @returns {Object} - An object containing the calculated rate value, formula, and working calculation.
   */
  const calculateStartingFluidRate = () => {
    const val = deficit.rate.val + maintenance.rate.val;
    return {
      val,
      formula: "[Deficit replacement rate] + [Maintenance rate]",
      working: `[${deficit.rate.val.toFixed(
        1
      )}mL/hour] + [${maintenance.rate.val.toFixed(
        1
      )}mL/hour] = ${val.toFixed(1)}mL/hour`,
    };
  };

  /**
   * Calculates the restricted fluid rate to use after treatment for cerebral oedema:
   * the sum of 50% of the maintenance rate plus the deficit (less initial fluids)
   * replaced over 72 hours instead of 48. Calculated from the starting values: it
   * does not account for fluid already given before cerebral oedema was treated.
   * @returns {Object} - val, maintenancePercentage, deficitReplacementDuration,
   * deficitRate, maintenanceRate, formula and working.
   */
  const calculateCerebralOedemaFluidRate = () => {
    const { maintenancePercentage, deficitReplacementDuration } =
      config.cerebralOedemaFluids;
    const deficitRate = volumeToRate(
      deficit.volumeLessInitialFluids.val,
      deficitReplacementDuration
    );
    const maintenanceRate =
      (maintenance.rate.val * maintenancePercentage) / 100;
    const val = deficitRate + maintenanceRate;
    return {
      val,
      maintenancePercentage,
      deficitReplacementDuration,
      deficitRate,
      maintenanceRate,
      formula: `([Deficit volume less initial fluids] ÷ ${deficitReplacementDuration} hours) + (${maintenancePercentage}% x [Maintenance rate])`,
      working: `([${deficit.volumeLessInitialFluids.val.toFixed(
        0
      )}mL] ÷ ${deficitReplacementDuration} hours = ${deficitRate.toFixed(
        1
      )}mL/hour) + (${maintenancePercentage}% x [${maintenance.rate.val.toFixed(
        1
      )}mL/hour] = ${maintenanceRate.toFixed(1)}mL/hour) = ${val.toFixed(
        1
      )}mL/hour`,
    };
  };

  /**
   * Calculates the insulin rate (fixed Units/kg/hour, no maximum).
   * @returns {Object} - An object containing the insulin rate, formula and working calculation.
   */
  const calculateInsulinRate = () => {
    const unitsPerKgPerHour = config.insulin.unitsPerKgPerHour;
    const val = unitsPerKgPerHour * w;
    return {
      val,
      unitsPerKgPerHour,
      formula: `[${unitsPerKgPerHour} Units/kg/hour] x [Weight used (kg)]`,
      working: `[${unitsPerKgPerHour} Units/kg/hour] x [${kg(
        w
      )}] = ${val.toFixed(2)} Units/hour`,
    };
  };

  /**
   * Calculates a weight-based volume with no maximum (glucose bolus, HHS bolus, hypertonic saline).
   * @param {number} mlsPerKg - Volume per kg of weight used.
   * @returns {Object} - val, mlsPerKg, formula and working.
   */
  const calculateUncappedVolume = (mlsPerKg) => {
    const val = w * mlsPerKg;
    return {
      val,
      mlsPerKg,
      formula: `[${mlsPerKg}mL/kg] x [Weight used (kg)]`,
      working: `[${mlsPerKg}mL/kg] x [${kg(w)}] = ${val.toFixed(0)}mL`,
    };
  };

  /**
   * Calculates the mannitol dose range in grams.
   * @returns {Object} - min, max, gramsPerKg, formula and working.
   */
  const calculateMannitolDose = () => {
    const gramsPerKg = config.mannitol.gramsPerKg;
    const [minPerKg, maxPerKg] = gramsPerKg;
    const min = minPerKg * w;
    const max = maxPerKg * w;
    return {
      min,
      max,
      gramsPerKg,
      formula: `[${minPerKg}g/kg] x [Weight used (kg)] to [${maxPerKg}g/kg] x [Weight used (kg)]`,
      working: `[${minPerKg}g/kg] x [${kg(w)}] = ${min.toFixed(
        1
      )}g to [${maxPerKg}g/kg] x [${kg(w)}] = ${max.toFixed(1)}g`,
    };
  };

  return {
    guidelineVersion: config.guidelineVersion,
    weight,
    severity,
    shockBolusVolume,
    initialFluidsVolume,
    deficit,
    maintenance,
    startingFluidRate: calculateStartingFluidRate(),
    cerebralOedemaFluidRate: calculateCerebralOedemaFluidRate(),
    insulinRate: calculateInsulinRate(),
    glucoseBolusVolume: calculateUncappedVolume(config.mlsPerKg.glucoseBolus),
    hhsBolusVolume: calculateUncappedVolume(config.mlsPerKg.hhsBolus),
    hypertonicSalineVolume: calculateUncappedVolume(
      config.mlsPerKg.hypertonicSaline
    ),
    mannitolDose: calculateMannitolDose(),
    errors,
  };
};

module.exports = { calculateVariables, lookupWeightLimit3SD };
