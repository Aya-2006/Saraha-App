import {
  providerEnum,
  
  userModel,
} from "../../DB/models/User.model.js";
import { asyncHandler, successResponse } from "../../utils/response.js";
import * as DBservice from "../../DB/db.service.js";
import { generateEncryption } from "../../utils/security/encryption.security.js";
import {
  generateHash,
  compareHash,
} from "../../utils/security/hash.security.js";
import jwt from "jsonwebtoken";
import { generateLoginCredentials } from "../../utils/security/token.security.js";
import { OAuth2Client } from "google-auth-library";
import { emailEvent } from "../../utils/event/email.event.js";
import { customAlphabet } from "nanoid";
const client = new OAuth2Client();

export const signup = asyncHandler(async (req, res, next) => {
  const { fullName, email, password, phone } = req.body;

  if (await DBservice.findOne({ model: userModel, filter: { email } })) {
    return next(new Error("Email already exists"), { cause: 409 });
  }

  const hashedPassword = await generateHash({ plaintext: password });
  const encryptedPhone = await generateEncryption({ plaintext: phone });
  // Before save user in DB
  const otp = customAlphabet("123456789", 6)(); 
  const confirmEmailOtp = await generateHash({ plaintext: otp });

  const user = await DBservice.create({
    model: userModel,
    data: [
      {
        fullName,
        email,
        password: hashedPassword,
        phone: encryptedPhone,
        confirmEmailOtp,
      },
    ],
  });
  emailEvent.emit("confirmEmail", { to: email, otp: otp });

  return successResponse({ res, status: 201, data: { user } });
});

     


export const confirmEmail = asyncHandler(async (req, res, next) => {
  const { email, otp } = req.body;

  const user = await DBservice.findOne({
    model: userModel,
    filter: {
      email,
      confirmEmail: { $exists: false },
      confirmEmailOtp: { $exists: true },
    },
  });

  if (!user) {
    return next(
      new Error("Invalid account or already verified", { cause: 404 })
    );
  }

  ////////////   confirm Email only 5 attempts   ////////////
  if (user.confirmEmailBanUntil && user.confirmEmailBanUntil > new Date()) {
    const remainingMs = user.confirmEmailBanUntil - new Date();
    const remainingSec = Math.ceil(remainingMs / 1000);
    return next(
      new Error(
        `You are temporarily banned Try again after ${remainingSec} seconds.`
      )
    );
  }

  if (user.confirmEmailBanUntil && user.confirmEmailBanUntil <= new Date()) {
    user.failedConfirmEmailAttempts = 0;
    user.confirmEmailBanUntil = null;
    await user.save();
  }

  const isOtpValid = await compareHash({
    plaintext: otp,
    hashValue: user.confirmEmailOtp,
  });

  if (!isOtpValid) {
    
    user.failedConfirmEmailAttempts += 1;

    
    if (user.failedConfirmEmailAttempts >= 5) {
      user.confirmEmailBanUntil = new Date(Date.now() + 5 * 60 * 1000);
    }

    await user.save();
    return next(new Error("Invalid OTP"));
  }

  // create data and mack all counter =0
  user.failedConfirmEmailAttempts = 0;
  user.confirmEmailBanUntil = null;
  user.confirmEmail = new Date();
  user.confirmEmailOtp = undefined;

  await user.save();

  return successResponse({
    res,
    status: 200,
    message: "Email confirmed successfully",
    data: {},
  });
});

export const login = asyncHandler(async (req, res, next) => {
 

  const { email, password } = req.body;

  const user = await DBservice.findOne({
    model: userModel,
    filter: { email, provider: providerEnum.system },
  });

  if (!user)
    return next(new Error("Invalid email or password"), { cause: 404 });

  if (!user.confirmEmail) {
    return next(new Error("pleas verify your account first", { cause: 400 }));
  }

  if (!(await compareHash({ plaintext: password, hashValue: user.password }))) {
    return next(new Error("In-valid login Data", { cause: 401 }));
  }

  

  const credentials = await generateLoginCredentials({ user }); 

  return successResponse({
    res,
    status: 200,
    data: { token: credentials },
  });
});

export const sendForgotPassword = asyncHandler(async (req, res, next) => {
  const { email } = req.body;
  const otp = customAlphabet("0123456789", 6)();
  const user = await DBservice.findOneAndUpdate({
    model: userModel,
    filter: {
      email,
      confirmEmail: { $exists: true },
      deletedAt: { $exists: false },
      provider: providerEnum.system,
    },
    data: {
      forgotPasswordOtp: await generateHash({ plaintext: otp }),
    },
  });

  if (!user) {
    return next(new Error("In-valid account", { cause: 404 }));
  }
  emailEvent.emit("sendForgotPassword", {
    to: email,
    subject: "Forgot password",
    title: "Reset-password",
    otp,
  });
  return successResponse({ res });
});

export const verifyForgotPassword = asyncHandler(async (req, res, next) => {
  const { email, otp } = req.body;
  const user = await DBservice.findOne({
    model: userModel,
    filter: {
      email,
      confirmEmail: { $exists: true },
      deletedAt: { $exists: false },
      forgotPasswordOtp: { $exists: true },
      provider: providerEnum.system,
    },
  });

  if (!user) {
    return next(new Error("In-valid account", { cause: 404 }));
  }

  if (
    !(await compareHash({ plaintext: otp, hashValue: user.forgotPasswordOtp }))
  ) {
    return next(new Error("In-valid otp", { cause: 400 }));
  }

  return successResponse({ res });
});

export const resetPassword = asyncHandler(async (req, res, next) => {
  const { email, otp, password } = req.body;
  const user = await DBservice.findOne({
    model: userModel,
    filter: {
      email,
      confirmEmail: { $exists: true },
      deletedAt: { $exists: false },
      forgotPasswordOtp: { $exists: true },
      provider: providerEnum.system, 
    },
  });

  if (!user) {
    return next(new Error("In-valid account", { cause: 404 }));
  }
  if (
    !(await compareHash({ plaintext: otp, hashValue: user.forgotPasswordOtp }))
  ) {
    return next(new Error("In-valid otp", { cause: 400 }));
  }
  await DBservice.updateOne({
    model: userModel,
    filter: {
      email,
    },
    data: {
      password: await generateHash({ plaintext: password }),
    },
  });

  return successResponse({ res });
});

async function verifyGoogleAccount({ idToken } = {}) {
  const ticket = await client.verifyIdToken({
    idToken,
    audience: process.env.WEB_CLIENT_ID.split(","),
  });
  const payload = ticket.getPayload();
  return payload;
}

export const signupWithGmail = asyncHandler(async (req, res, next) => {
  const { idToken } = req.body;
  const { name, email, email_verified, picture } = await verifyGoogleAccount({
    idToken,
  });
  if (!email_verified) {
    return next(new Error("not verified account", { cause: 400 }));
  }
  const user = await DBservice.findOne({ model: userModel, filter: { email } });
  if (user) {
    if (user.provider === providerEnum.google) {
      const credentials = await getLoginCredentials(user);
      return successResponse({ res, data: { credentials } });
      
    }
    return next(new Error("email exist", { cause: 404 }));
  }
  const [newUser] = await DBservice.create({
    model: userModel,
    data: [
      {
        fullName: name,
        email: email,
        picture,
        confirmEmail: Date.now(),
        provider: providerEnum.google,
      },
    ],
  });

  return successResponse({ res, status: 201, data: { user: newUser._id } });
});



export const loginWithGmail = asyncHandler(async (req, res, next) => {
  const { idToken } = req.body;
  const { email, email_verified } = await verifyGoogleAccount({ idToken });

  if (!email_verified) {
    return next(new Error("not verified account ", { cause: 400 }));
  }

  const user = await DBservice.findOne({
    model: userModel,
    filter: { email, provider: providerEnum.google },
  });

  if (!user) {
    return next(
      new Error("  in-valid login data or in-valid provider", { cause: 404 })
    );
  }

  const credentials = await getNewLoginCredentials({ user });

  successResponse({ res, status: 200, data: { credentials } });
});

// refreshToken
export const refreshToken = async (req, res, next) => {
  const { authorization } = req.headers;
  const payload = jwt.verify(
    authorization,
    process.env.REFRESH_TOKEN_SIGNATURE
  );
  const user = await findById(userModel, payload._id);
  if (!user) {
    return next(new Error("User Not Found"), { cause: 404 });
  }

  const accessToken = jwt.sign({
    _id: user._id,
    email: user.email,
    signature: process.env.TOKEN_SIGNATURE,
    options: { expiresIn: `20 s` },
  });
  successResponse({ res, data: { accessToken }, status: 202 });
};
